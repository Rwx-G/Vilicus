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
//! whose reader is a program goes with its element ([`Name::Dropped`]); so do SVG and MathML, up to where a browser
//! ends them ([`foreign`]). Any other element that is not kept leaves its text: that of `noscript` too, since it is
//! what a browser shows where no script runs.
//!
//! No text that a browser shows is lost without being told as a cut: a stranger may want that. So an element that goes
//! with its content and never ends, and so takes all that follows, is told; and so is one of which this reader cannot
//! say for sure where a browser ends it ([`Reader::ends_around`]). What a browser too reads as one comment, or as one
//! tag, is not.
//!
//! # What it may cost
//!
//! The text is read once, from its start to its end, and each step looks at no more than [`tree::MAX_DEPTH`] open
//! elements, and a link at no more than [`tree::MAX_LINKS`] others. Nothing calls itself. What is longer than a limit here is cut, and it is said that it was
//! ([`ExternalLinks::is_whole`], [`ExternalLinks::has_all_links`]).

#[cfg(any(test, feature = "testing"))]
mod check;
mod foreign;
mod tags;
#[cfg(test)]
mod tests;
mod tree;

use html5gum::{Emitter, Error, State, Tokenizer};
use vilicus_proto::client::{ExternalLink, ExternalLinks};
use vilicus_proto::gateway::TicketedContent;
use vilicus_proto::wire::ByteString;

#[cfg(feature = "testing")]
pub use self::check::check;
use self::foreign::Foreign;
use self::tags::{Attributes, Name};
use self::tree::{MAX_DEPTH, Tree};

/// The most bytes of HTML that are read. `[ASSUMPTION]`: no document fixes it. It is half of what the Core can send.
pub const MAX_HTML_LEN: usize = 512 * 1024;

/// What external HTML became.
pub struct Shown {
    /// HTML that a page may hold in its body: it asks for nothing, runs nothing and leads nowhere.
    pub html: String,
    /// Where its links led.
    pub links: Vec<ExternalLink>,
    /// Whether it has all of the text that a browser shows as text.
    pub is_whole: bool,
    /// Whether no link was left out for being one too many.
    pub has_all_links: bool,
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

/// The links of the content that was `given`, and the ticket of its frame, for a client that `has_frame` for it. One
/// that has none leaves it unused.
pub(crate) fn links_of(given: &TicketedContent, has_frame: bool) -> ExternalLinks {
    let read = read(&given.content.html);
    ExternalLinks {
        links: read.links,
        is_whole: read.is_whole && !given.content.is_cut,
        has_all_links: read.has_all_links,
        frame_ticket: has_frame.then(|| ByteString(given.ticket.as_bytes().to_vec())),
    }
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
    dropped: Option<Dropped>,
    others: Others,
}

/// The elements that are open and not written ([`Name::Other`]), whose end tags end what is in them all the same.
#[derive(Default)]
struct Others {
    /// By their names, each with how many are written around it; no more than [`MAX_DEPTH`].
    open: Vec<(Vec<u8>, usize)>,
    /// Whether a browser may have others open, or have ended some that are written.
    may_differ: bool,
}

impl Others {
    fn start(&mut self, name: &[u8], depth: usize) {
        if self.open.len() < MAX_DEPTH {
            self.open.push((name.to_vec(), depth));
        } else {
            self.may_differ = true;
        }
    }

    fn end(&mut self, name: &[u8], depth: usize) {
        let Some(index) = self.open.iter().rposition(|(open, _)| open == name) else {
            return;
        };
        // An end tag that crosses others may end them too, or nothing.
        self.may_differ |= index + 1 != self.open.len() || self.open[index].1 != depth;
        self.open.remove(index);
    }

    /// Takes a tag that left `kept` of the elements open that are written.
    fn stay_in(&mut self, kept: usize) {
        // Where one of these stands between, a browser may not have ended the others.
        self.may_differ |= self.open.iter().any(|(_, depth)| *depth > kept);
    }

    fn has(&self, name: &[u8]) -> bool {
        self.open.iter().any(|(open, _)| open == name)
    }
}

/// What is left out with its content.
enum Dropped {
    /// An element of HTML by its name, and how many of that name are open.
    Html(Vec<u8>, usize),
    /// An element of another language.
    Foreign(Foreign),
}

impl Reader {
    /// Hands over the characters before a tag, a comment or the end.
    fn flush(&mut self) {
        if !self.text.is_empty() {
            match &mut self.dropped {
                None => self.tree.text(&String::from_utf8_lossy(&self.text)),
                Some(Dropped::Foreign(foreign)) => {
                    foreign.text(&self.text);
                    if foreign.has_lost() {
                        self.tree.cut();
                    }
                }
                Some(Dropped::Html(..)) => {}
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

    /// Reads a tag in what is left out, and says whether it is one of it.
    fn is_dropped(&mut self) -> bool {
        let has_ended = match &mut self.dropped {
            None => return false,
            Some(Dropped::Html(name, open)) => {
                if *name == self.name {
                    if !self.is_end_tag {
                        *open += 1;
                    } else if *open > 1 {
                        *open -= 1;
                    } else {
                        self.dropped = None;
                    }
                } else if matches!(Name::of(&self.name), Name::Foreign(_)) {
                    // Of the elements that go, only `template` has tags in it. In SVG or MathML some would mean
                    // something else, which is not looked for.
                    self.tree.cut();
                }
                return true;
            }
            Some(Dropped::Foreign(foreign)) => {
                let goes = if self.is_end_tag {
                    foreign.end(&self.name)
                } else {
                    foreign.start(&self.name, &self.attributes, self.is_self_closing)
                };
                if foreign.has_lost() {
                    self.tree.cut();
                }
                match goes {
                    foreign::Goes::AsAround if self.ends_around() => foreign::Goes::EndsBeforeTag,
                    goes => goes,
                }
            }
        };
        match has_ended {
            foreign::Goes::On | foreign::Goes::AsAround => true,
            foreign::Goes::EndsWithTag => {
                self.dropped = None;
                true
            }
            foreign::Goes::EndsBeforeTag => {
                self.dropped = None;
                false
            }
        }
    }

    /// Whether the end tag, of no element of the other language that is open, ends one around it, and so all in it.
    fn ends_around(&mut self) -> bool {
        let has_html =
            matches!(&self.dropped, Some(Dropped::Foreign(foreign)) if foreign.has_html());
        let (is_written, is_known) = match Name::of(&self.name) {
            Name::Shown(element) => (
                self.tree.would_end(element, has_html),
                self.tree.is_sure_of(element),
            ),
            _ => (false, !self.tree.may_differ()),
        };
        let is_other = self.others.has(&self.name);
        // Elements that are not written may stand in the way of one that is.
        let is_sure = is_known
            && !self.others.may_differ
            && !is_other
            && (self.others.open.is_empty() || !is_written);
        if !is_sure {
            self.tree.cut();
        }
        is_written || (is_other && !has_html)
    }

    fn start(&mut self) {
        let name = Name::of(&self.name);
        if matches!(name, Name::Dropped | Name::Foreign(_)) && self.others.has(b"select") {
            // Some browsers leave out its start tag there, and show the text.
            self.tree.cut();
        }
        match name {
            Name::Shown(element) => {
                self.tree.start(element, &self.attributes);
                self.others.stay_in(self.tree.kept());
            }
            Name::Area => self.tree.area(&self.attributes),
            Name::Dropped => {
                self.tree.other();
                self.dropped = Some(Dropped::Html(self.name.clone(), 1));
            }
            Name::Foreign(language) => {
                self.tree.foreign();
                if !self.is_self_closing {
                    let foreign = Foreign::new(language, &self.name);
                    self.dropped = Some(Dropped::Foreign(foreign));
                }
            }
            Name::Other => {
                self.tree.other_begins();
                self.others.start(&self.name, self.tree.depth());
            }
            Name::OtherVoid => self.tree.other(),
        }
    }

    fn end(&mut self) {
        match Name::of(&self.name) {
            Name::Shown(element) => {
                self.tree.end(element);
                self.others.stay_in(self.tree.kept());
            }
            _ => {
                self.tree.other();
                self.others.end(&self.name, self.tree.depth());
            }
        }
    }
}

impl Emitter for Reader {
    type Token = Tree;

    fn emit_current_tag(&mut self) -> Option<State> {
        self.end_attribute();
        self.flush();
        let is_dropped = self.is_dropped();
        // In SVG and in MathML these names say nothing about what follows.
        let is_foreign = is_dropped
            && matches!(&self.dropped, Some(Dropped::Foreign(foreign)) if !foreign.was_in_html());
        match (is_dropped, self.is_end_tag) {
            (true, _) => {}
            (false, true) => self.end(),
            (false, false) => self.start(),
        }
        self.attributes = Attributes::default();
        if self.is_end_tag {
            return None;
        }
        self.last_start.clone_from(&self.name);
        if is_foreign {
            return None;
        }
        // The elements whose content a browser that runs no script does not read as HTML.
        match self.name.as_slice() {
            b"title" | b"textarea" => Some(State::RcData),
            b"style" | b"xmp" | b"iframe" | b"noembed" | b"noframes" => Some(State::RawText),
            b"script" => Some(State::ScriptData),
            b"plaintext" => Some(State::PlainText),
            _ => None,
        }
    }

    fn current_is_appropriate_end_tag_token(&mut self) -> bool {
        self.is_end_tag && !self.last_start.is_empty() && self.last_start == self.name
    }

    fn adjusted_current_node_present_but_not_in_html_namespace(&mut self) -> bool {
        // Where it is, `<![CDATA[` begins text, and elsewhere a comment that ends sooner.
        matches!(&self.dropped, Some(Dropped::Foreign(foreign)) if !foreign.is_in_element_of_html())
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
        if self.dropped.is_some() {
            self.tree.cut();
        }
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
