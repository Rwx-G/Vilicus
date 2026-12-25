//! Where SVG and MathML end, for what is left out with them (the HTML standard, "The rules for parsing tokens in foreign
//! content", 13.2.6.5): at their end tag, or before a tag of HTML that a browser takes for the end of them all. Text
//! after that is shown by a browser, and so is not left out.

use super::tags::Attributes;
use super::tree::MAX_DEPTH;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Language {
    Svg,
    MathMl,
}

impl Language {
    pub(super) fn of(name: &[u8]) -> Option<Self> {
        match name {
            b"svg" => Some(Self::Svg),
            b"math" => Some(Self::MathMl),
            _ => None,
        }
    }

    /// Whether what is in its element `name` is HTML again: an "integration point".
    fn has_html_in(self, name: &[u8], attributes: &Attributes) -> bool {
        match self {
            Self::Svg => matches!(name, b"foreignobject" | b"desc" | b"title"),
            Self::MathMl => {
                matches!(name, b"mi" | b"mo" | b"mn" | b"ms" | b"mtext")
                    || (name == b"annotation-xml" && attributes.has_html_encoding())
            }
        }
    }
}

/// An element that is open.
struct Open {
    /// As a tag names it: in lowercase.
    name: Vec<u8>,
    language: Language,
    /// Whether its content is HTML, and if so, whether an element of HTML began in it.
    html: Option<HoldsElement>,
}

/// Whether HTML holds an element. Which of them are open is not kept, so all is said to be, once one was.
type HoldsElement = bool;

/// What a tag does to what is left out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Goes {
    On,
    /// The tag is the last of it.
    EndsWithTag,
    /// The tag is HTML that follows it.
    EndsBeforeTag,
    /// The end tag is for an element around it, if one of that name is open there.
    AsAround,
}

/// An element of another language that is left out with its content.
pub(super) struct Foreign {
    /// The outermost first, and no more than [`MAX_DEPTH`].
    open: Vec<Open>,
    was_in_html: bool,
    has_lost: bool,
}

impl Foreign {
    pub(super) fn new(language: Language, name: &[u8]) -> Self {
        let mut foreign = Self {
            open: Vec::new(),
            was_in_html: false,
            has_lost: false,
        };
        foreign.push(name, language, None);
        foreign
    }

    /// Whether the last start tag was read as one of HTML.
    pub(super) fn was_in_html(&self) -> bool {
        self.was_in_html
    }

    /// Whether a browser may show something of what was left out, as text or by ending it sooner.
    pub(super) fn has_lost(&self) -> bool {
        self.has_lost
    }

    /// Whether what follows is right in an element of HTML.
    pub(super) fn is_in_element_of_html(&self) -> bool {
        self.open.last().is_some_and(|open| open.html == Some(true))
    }

    /// Whether an element with HTML in it is open.
    pub(super) fn has_html(&self) -> bool {
        self.open.iter().any(|open| open.html.is_some())
    }

    /// Takes text, which is shown in some elements and not in others.
    pub(super) fn text(&mut self, text: &[u8]) {
        let is_in = |names: &[&[u8]]| {
            let mut open = self.open.iter();
            open.any(|open| names.contains(&open.name.as_slice()))
        };
        let is_math = |open: &Open| open.language == Language::MathMl;
        let is_shown = !is_in(&[b"title", b"desc", b"metadata", b"style", b"script"])
            && !is_in(&[b"annotation", b"annotation-xml"])
            && (is_in(&[b"text", b"foreignobject"]) || self.open.iter().any(is_math));
        if is_shown && !text.trim_ascii().is_empty() {
            self.has_lost = true;
        }
    }

    pub(super) fn start(
        &mut self,
        name: &[u8],
        attributes: &Attributes,
        is_self_closing: bool,
    ) -> Goes {
        let Some(last) = self.open.last_mut() else {
            return Goes::EndsBeforeTag;
        };
        self.was_in_html = last.html.is_some();
        let language = if let Some(holds_element) = &mut last.html {
            let Some(inner) = Language::of(name) else {
                *holds_element = true;
                self.has_lost = true;
                return Goes::On;
            };
            inner
        } else if ends_foreign(name, attributes) {
            return self.leave_for_html();
        } else if last.name == b"annotation-xml" && name == b"svg" {
            Language::Svg
        } else {
            last.language
        };
        if !is_self_closing {
            let html = language.has_html_in(name, attributes).then_some(false);
            self.push(name, language, html);
        }
        Goes::On
    }

    pub(super) fn end(&mut self, name: &[u8]) -> Goes {
        if matches!(name, b"br" | b"p") {
            return self.leave_for_html();
        }
        let Some(index) = self.open.iter().rposition(|open| open.name == name) else {
            return Goes::AsAround;
        };
        self.open.truncate(index);
        if self.open.is_empty() {
            Goes::EndsWithTag
        } else {
            Goes::On
        }
    }

    /// Goes back to the last element with HTML in it, for an element of HTML, or ends.
    fn leave_for_html(&mut self) -> Goes {
        while let Some(last) = self.open.last_mut() {
            if let Some(holds_element) = &mut last.html {
                *holds_element = true;
                self.has_lost = true;
                return Goes::On;
            }
            self.open.pop();
        }
        Goes::EndsBeforeTag
    }

    fn push(&mut self, name: &[u8], language: Language, html: Option<HoldsElement>) {
        if self.open.len() < MAX_DEPTH {
            self.open.push(Open {
                name: name.to_vec(),
                language,
                html,
            });
        } else {
            self.has_lost = true;
        }
    }
}

/// Whether the start tag `name` ends every element of another language it is right in.
fn ends_foreign(name: &[u8], attributes: &Attributes) -> bool {
    matches!(
        name,
        b"b" | b"big"
            | b"blockquote"
            | b"body"
            | b"br"
            | b"center"
            | b"code"
            | b"dd"
            | b"div"
            | b"dl"
            | b"dt"
            | b"em"
            | b"embed"
            | b"h1"
            | b"h2"
            | b"h3"
            | b"h4"
            | b"h5"
            | b"h6"
            | b"head"
            | b"hr"
            | b"i"
            | b"img"
            | b"li"
            | b"listing"
            | b"menu"
            | b"meta"
            | b"nobr"
            | b"ol"
            | b"p"
            | b"pre"
            | b"ruby"
            | b"s"
            | b"small"
            | b"span"
            | b"strong"
            | b"strike"
            | b"sub"
            | b"sup"
            | b"table"
            | b"tt"
            | b"u"
            | b"ul"
            | b"var"
    ) || (name == b"font" && attributes.has_look_of_font())
}
