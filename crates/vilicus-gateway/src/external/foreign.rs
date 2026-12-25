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

/// An element that decides how what is in it is read. The others are not kept.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Open {
    /// `svg` or `math`.
    Root(Language),
    /// One whose content is HTML, by its name.
    Html(Vec<u8>),
}

/// What a tag does to what is left out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Goes {
    On,
    /// The tag is the last of it.
    EndsWithTag,
    /// The tag is HTML that follows it.
    EndsBeforeTag,
}

/// An element of another language that is left out with its content.
pub(super) struct Foreign {
    /// The outermost first, and no more than [`MAX_DEPTH`]: what is deeper ends early, and its text is shown.
    open: Vec<Open>,
    was_in_html: bool,
}

impl Foreign {
    pub(super) fn new(language: Language) -> Self {
        Self {
            open: vec![Open::Root(language)],
            was_in_html: false,
        }
    }

    /// Whether the last tag was read as one of HTML.
    pub(super) fn was_in_html(&self) -> bool {
        self.was_in_html
    }

    pub(super) fn start(
        &mut self,
        name: &[u8],
        attributes: &Attributes,
        is_self_closing: bool,
    ) -> Goes {
        let Some(Open::Root(language)) = self.open.last() else {
            self.was_in_html = true;
            if let Some(inner) = Language::of(name)
                && !is_self_closing
            {
                self.push(Open::Root(inner));
            }
            return Goes::On;
        };
        self.was_in_html = false;
        if ends_foreign(name, attributes) {
            return self.leave_for_html();
        }
        if is_self_closing {
            return Goes::On;
        }
        let language = *language;
        if Language::of(name) == Some(language) {
            self.push(Open::Root(language));
        } else if language.has_html_in(name, attributes) {
            self.push(Open::Html(name.to_vec()));
        }
        Goes::On
    }

    pub(super) fn end(&mut self, name: &[u8]) -> Goes {
        let is_in_html = matches!(self.open.last(), Some(Open::Html(_)));
        if !is_in_html && matches!(name, b"br" | b"p") {
            return self.leave_for_html();
        }
        let is_it = |open: &Open| match open {
            Open::Root(language) => Language::of(name) == Some(*language),
            Open::Html(of) => of == name,
        };
        if let Some(index) = self.open.iter().rposition(is_it) {
            self.open.truncate(index);
        }
        if self.open.is_empty() {
            Goes::EndsWithTag
        } else {
            Goes::On
        }
    }

    /// Goes back to the last element with HTML in it, or ends.
    fn leave_for_html(&mut self) -> Goes {
        let last = self
            .open
            .iter()
            .rposition(|open| matches!(open, Open::Html(_)));
        self.open.truncate(last.map_or(0, |index| index + 1));
        if self.open.is_empty() {
            Goes::EndsBeforeTag
        } else {
            Goes::On
        }
    }

    fn push(&mut self, open: Open) {
        if self.open.len() < MAX_DEPTH {
            self.open.push(open);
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
