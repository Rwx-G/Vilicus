//! Reads HTML from outside the household, and writes another that can do nothing (spine AD-19; D139, D182).
//!
//! [`html5gum`] cuts the text into tags and characters; nothing else of it is kept. What is shown is written anew by
//! [`tree`] from the elements and attribute values of [`tags`], closed types that have no way to hold an address, a
//! style or a script, and from text whose every special character is escaped. No byte of a tag is copied.
//!
//! # Why a browser reads what was written, and nothing else
//!
//! A cut is no tree: which element holds which is what a browser makes of the tags, and content is dangerous when
//! the two differ. So the rules of the HTML standard under which a browser closes, moves or adds an element are kept
//! as the text is written: what is written needs none of them. Reading it again gives the same text, and a browser
//! that shows it and is asked for its HTML gives it back (`web/browser/`).
//!
//! What a browser does not read as tags is known by the element it is in ([`Emitter::emit_current_tag`]). Content
//! whose reader is a program goes with its element ([`tags::is_dropped`]); so do SVG and MathML, whose rules are
//! others. Any other element that is not kept leaves its text.
//!
//! # What it may cost
//!
//! The text is read once, from its start to its end, and each step looks at no more than [`tree::MAX_DEPTH`] open
//! elements. Nothing calls itself. What is longer than a limit here is cut, and it is said that it was
//! ([`ExternalLinks::is_whole`]).

#[cfg(any(test, feature = "testing"))]
mod check;
mod tags;
#[cfg(test)]
mod tests;
mod tree;

use html5gum::{Emitter, Error, State, Tokenizer};
use vilicus_proto::client::ExternalLinks;

#[cfg(feature = "testing")]
pub use self::check::check;
use self::tags::{Attributes, Name};
use self::tree::Tree;

/// The most bytes of HTML that are read. `[ASSUMPTION]`: no document fixes it. It is half of what the Core can send.
pub const MAX_HTML_LEN: usize = 512 * 1024;

/// What external HTML became.
pub struct Shown {
    /// HTML that a page may hold in its body: it asks for nothing, runs nothing and leads nowhere.
    pub html: String,
    /// Where its links led.
    pub links: ExternalLinks,
}

/// Reads `html`, whatever it holds. What is after [`MAX_HTML_LEN`] is left out.
pub fn read(html: &str) -> Shown {
    let end = html.floor_char_boundary(MAX_HTML_LEN);
    let reader = Reader {
        tree: Tree::new(end < html.len()),
        ..Reader::default()
    };
    // The reader gives one token, its tree, at the end.
    let tree = Tokenizer::new_with_emitter(&html[..end], reader).next();
    let Some(Ok(tree)) = tree else {
        return Tree::new(true).finished();
    };
    tree.finished()
}

/// The links of `html`, for the client.
pub(crate) fn links_of(html: &str) -> ExternalLinks {
    read(html).links
}

/// What the tokenizer tells, put into words of [`tags`] and handed to the tree.
#[derive(Default)]
struct Reader {
    tree: Tree,
    has_ended: bool,
    /// Characters since the last tag.
    text: Vec<u8>,
    is_end_tag: bool,
    is_self_closing: bool,
    name: Vec<u8>,
    /// The name of the last start tag: the end tag of that name is what ends an element whose content is no HTML.
    last_start: Vec<u8>,
    attribute: Vec<u8>,
    value: Vec<u8>,
    attributes: Attributes,
    /// The element that is left out with its content, and how many of its name are open.
    dropped: Option<(Vec<u8>, usize)>,
}

impl Reader {
    /// Hands over the characters before a tag, a comment or the end.
    fn flush(&mut self) {
        if !self.text.is_empty() {
            if self.dropped.is_none() {
                self.tree.text(&String::from_utf8_lossy(&self.text));
            }
            self.text.clear();
        }
    }

    fn end_attribute(&mut self) {
        if !self.attribute.is_empty() {
            self.attributes.take(&self.attribute, &self.value);
            self.attribute.clear();
        }
        self.value.clear();
    }

    fn is_in(&self, names: &[&[u8]]) -> bool {
        let dropped = self.dropped.as_ref();
        dropped.is_some_and(|(name, _)| names.contains(&name.as_slice()))
    }

    fn start(&mut self) {
        let name = Name::of(&self.name);
        if let Some((dropped, open)) = &mut self.dropped {
            if *dropped == self.name && !(self.is_self_closing && name == Name::Foreign) {
                *open += 1;
            }
            return;
        }
        match name {
            Name::Shown(element) => self.tree.start(element, &self.attributes),
            Name::Area => self.tree.area(&self.attributes),
            Name::Foreign if self.is_self_closing => self.tree.other(),
            Name::Dropped | Name::Foreign => {
                self.tree.other();
                self.dropped = Some((self.name.clone(), 1));
            }
            Name::Other => self.tree.other(),
        }
    }

    fn end(&mut self) {
        if let Some((dropped, open)) = &mut self.dropped {
            if *dropped == self.name {
                *open -= 1;
                if *open == 0 {
                    self.dropped = None;
                }
            }
            return;
        }
        match Name::of(&self.name) {
            Name::Shown(element) => self.tree.end(element),
            _ => self.tree.other(),
        }
    }
}

/// The elements of other languages than HTML.
const FOREIGN: &[&[u8]] = &[b"svg", b"math"];

impl Emitter for Reader {
    type Token = Tree;

    fn emit_current_tag(&mut self) -> Option<State> {
        self.end_attribute();
        self.flush();
        if self.is_end_tag {
            self.end();
        } else {
            self.start();
            self.last_start.clone_from(&self.name);
        }
        self.attributes = Attributes::default();
        // In SVG and in MathML these names say nothing about what follows.
        if self.is_end_tag || self.is_in(FOREIGN) {
            return None;
        }
        // The elements whose content a browser does not read as HTML. `noscript` is one where scripts may run, and
        // is left out here wherever its end is.
        match self.name.as_slice() {
            b"title" | b"textarea" => Some(State::RcData),
            b"style" | b"xmp" | b"iframe" | b"noembed" | b"noframes" | b"noscript" => {
                Some(State::RawText)
            }
            b"script" => Some(State::ScriptData),
            b"plaintext" => Some(State::PlainText),
            _ => None,
        }
    }

    fn current_is_appropriate_end_tag_token(&mut self) -> bool {
        self.is_end_tag && !self.last_start.is_empty() && self.last_start == self.name
    }

    fn adjusted_current_node_present_but_not_in_html_namespace(&mut self) -> bool {
        self.is_in(FOREIGN)
    }

    fn pop_token(&mut self) -> Option<Tree> {
        // There is no more to read once there is no more room.
        if self.has_ended || self.tree.is_full() {
            Some(std::mem::take(&mut self.tree))
        } else {
            None
        }
    }

    fn emit_eof(&mut self) {
        self.flush();
        self.has_ended = true;
    }

    fn emit_string(&mut self, text: &[u8]) {
        self.text.extend_from_slice(text);
    }

    fn init_start_tag(&mut self) {
        self.name.clear();
        self.is_end_tag = false;
        self.is_self_closing = false;
        self.attributes = Attributes::default();
    }

    fn init_end_tag(&mut self) {
        self.init_start_tag();
        self.is_end_tag = true;
    }

    fn set_self_closing(&mut self) {
        self.is_self_closing = true;
    }

    fn push_tag_name(&mut self, name: &[u8]) {
        self.name.extend_from_slice(name);
    }

    fn init_attribute(&mut self) {
        self.end_attribute();
    }

    fn push_attribute_name(&mut self, name: &[u8]) {
        self.attribute.extend_from_slice(name);
    }

    fn push_attribute_value(&mut self, value: &[u8]) {
        self.value.extend_from_slice(value);
    }

    fn init_comment(&mut self) {
        self.flush();
        self.tree.other();
    }

    fn init_doctype(&mut self) {
        self.init_comment();
    }

    fn init_processing_instruction(&mut self) {
        self.init_comment();
    }

    fn set_last_start_tag(&mut self, name: Option<&[u8]>) {
        self.last_start = name.unwrap_or_default().to_vec();
    }

    fn should_emit_errors(&mut self) -> bool {
        false
    }

    // Nothing is kept of these.
    fn emit_error(&mut self, _: Error) {}
    fn emit_current_comment(&mut self) {}
    fn emit_current_doctype(&mut self) {}
    fn emit_current_processing_instruction(&mut self) {}
    fn set_force_quirks(&mut self) {}
    fn push_comment(&mut self, _: &[u8]) {}
    fn push_doctype_name(&mut self, _: &[u8]) {}
    fn set_doctype_public_identifier(&mut self, _: &[u8]) {}
    fn set_doctype_system_identifier(&mut self, _: &[u8]) {}
    fn push_doctype_public_identifier(&mut self, _: &[u8]) {}
    fn push_doctype_system_identifier(&mut self, _: &[u8]) {}
    fn push_processing_instruction_target(&mut self, _: &[u8]) {}
    fn push_processing_instruction_data(&mut self, _: &[u8]) {}
}
