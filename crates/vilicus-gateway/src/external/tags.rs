//! What may be written of external HTML: the elements, and the values of their attributes (D139, D182). Both are
//! closed types. Whatever has none here is not written.

use std::fmt::{self, Write as _};

use super::foreign::Language as ForeignLanguage;

/// What an element is to the rules that say which may be in which.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    /// It holds nothing, and has no end tag.
    Void,
    /// Text and its marks.
    Inline,
    /// `a`: none is in another.
    Link,
    /// `p`: it ends where a block begins.
    Paragraph,
    /// It ends the paragraph it is in.
    Block,
    /// As a block that holds nothing.
    Rule,
    /// As a block; none begins right in another.
    Heading,
    /// `ul`, `ol` and `dl`: a block, beyond which no item is looked for.
    List,
    /// An item, which ends the one before it.
    Item,
    /// `dt` and `dd`, which end one another.
    Term,
    /// `table`.
    Table,
    /// In a table alone.
    Caption,
    /// `colgroup`, in a table alone.
    Columns,
    /// `col`, in `colgroup` alone.
    Column,
    /// `thead`, `tbody` and `tfoot`, in a table alone.
    Section,
    /// `tr`, in a section alone.
    Row,
    /// `td` and `th`, in a row alone.
    Cell,
}

macro_rules! elements {
    ($($element:ident $name:literal $kind:ident,)+) => {
        /// The elements that are written.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub(super) enum Element {
            $($element,)+
        }

        impl Element {
            #[cfg(any(test, feature = "testing"))]
            pub(super) const ALL: &[Self] = &[$(Self::$element),+];

            pub(super) const fn name(self) -> &'static str {
                match self {
                    $(Self::$element => $name,)+
                }
            }

            pub(super) const fn kind(self) -> Kind {
                match self {
                    $(Self::$element => Kind::$kind,)+
                }
            }

            fn named(name: &[u8]) -> Option<Self> {
                $(
                    if name == $name.as_bytes() {
                        return Some(Self::$element);
                    }
                )+
                None
            }
        }
    };
}

elements! {
    A "a" Link,
    Abbr "abbr" Inline,
    B "b" Inline,
    Bdi "bdi" Inline,
    Bdo "bdo" Inline,
    Blockquote "blockquote" Block,
    Br "br" Void,
    Caption "caption" Caption,
    Cite "cite" Inline,
    Code "code" Inline,
    Col "col" Column,
    Colgroup "colgroup" Columns,
    Dd "dd" Term,
    Del "del" Inline,
    Dfn "dfn" Inline,
    Div "div" Block,
    Dl "dl" List,
    Dt "dt" Term,
    Em "em" Inline,
    H1 "h1" Heading,
    H2 "h2" Heading,
    H3 "h3" Heading,
    H4 "h4" Heading,
    H5 "h5" Heading,
    H6 "h6" Heading,
    Hr "hr" Rule,
    I "i" Inline,
    Ins "ins" Inline,
    Kbd "kbd" Inline,
    Li "li" Item,
    Mark "mark" Inline,
    Ol "ol" List,
    P "p" Paragraph,
    Pre "pre" Block,
    Q "q" Inline,
    S "s" Inline,
    Samp "samp" Inline,
    Small "small" Inline,
    Span "span" Inline,
    Strong "strong" Inline,
    Sub "sub" Inline,
    Sup "sup" Inline,
    Table "table" Table,
    Tbody "tbody" Section,
    Td "td" Cell,
    Tfoot "tfoot" Section,
    Th "th" Cell,
    Thead "thead" Section,
    Time "time" Inline,
    Tr "tr" Row,
    U "u" Inline,
    Ul "ul" List,
    Var "var" Inline,
    Wbr "wbr" Void,
}

/// What the name of a tag says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Name {
    /// It is written.
    Shown(Element),
    /// `area`: it is not written, and may lead somewhere.
    Area,
    /// It goes with its content, which is for a program or is shown nowhere.
    Dropped,
    /// So does an element of another language, whose start tag may be its end too.
    Foreign(ForeignLanguage),
    /// It goes, and its text stays.
    Other,
    /// It goes and holds nothing, or is there whatever the tags say.
    OtherVoid,
}

impl Name {
    pub(super) fn of(name: &[u8]) -> Self {
        match name {
            b"area" => Self::Area,
            b"script" | b"style" | b"template" | b"title" | b"iframe" | b"noembed"
            | b"noframes" => Self::Dropped,
            b"base" | b"basefont" | b"bgsound" | b"body" | b"embed" | b"frame" | b"frameset"
            | b"head" | b"html" | b"image" | b"img" | b"input" | b"keygen" | b"link" | b"meta"
            | b"param" | b"source" | b"track" => Self::OtherVoid,
            name => match (ForeignLanguage::of(name), Element::named(name)) {
                (Some(language), _) => Self::Foreign(language),
                (None, Some(element)) => Self::Shown(element),
                (None, None) => Self::Other,
            },
        }
    }
}

/// The direction of text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Direction {
    LeftToRight,
    RightToLeft,
    Auto,
}

/// What the header of a table is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Scope {
    Row,
    Column,
    RowGroup,
    ColumnGroup,
}

/// How many columns or rows a cell takes: at least two, since one is what it takes without the attribute.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Span(u16);

/// The most columns or rows of one cell. `[ASSUMPTION]`: a browser lays out each, so the largest that HTML allows
/// would keep it busy for a few bytes.
const MAX_SPAN: u16 = 100;

/// The longest tag of a language, as RFC 5646 (4.4.1) advises to provide for.
const MAX_LANGUAGE_LEN: usize = 35;

/// A tag of a language: letters, digits and hyphens.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Language(String);

/// The values that a start tag may have, each read once: of an attribute given twice the first counts, even when it
/// says nothing, as in a browser.
#[derive(Clone, Debug, Default)]
pub(super) struct Attributes {
    language: Option<Option<Language>>,
    direction: Option<Option<Direction>>,
    columns: Option<Option<Span>>,
    rows: Option<Option<Span>>,
    scope: Option<Option<Scope>>,
    /// Where a link leads. It is never written: it goes to the client.
    href: Option<String>,
    /// These two say where an element of another language ends (`foreign`).
    has_look_of_font: bool,
    has_html_encoding: Option<bool>,
}

impl Attributes {
    /// Takes the attribute `name`, in lowercase, of the value `value`.
    pub(super) fn take(&mut self, name: &[u8], value: &[u8]) {
        let value = String::from_utf8_lossy(value);
        let word = || value.trim_ascii();
        match name {
            b"lang" => {
                self.language.get_or_insert_with(|| Language::of(word()));
            }
            b"dir" => {
                self.direction.get_or_insert_with(|| Direction::of(word()));
            }
            b"colspan" => {
                self.columns.get_or_insert_with(|| Span::of(word()));
            }
            b"rowspan" => {
                self.rows.get_or_insert_with(|| Span::of(word()));
            }
            b"scope" => {
                self.scope.get_or_insert_with(|| Scope::of(word()));
            }
            b"href" => {
                self.href.get_or_insert_with(|| value.into_owned());
            }
            b"color" | b"face" | b"size" => self.has_look_of_font = true,
            b"encoding" => {
                let is_html = |of: &&str| value.eq_ignore_ascii_case(of);
                self.has_html_encoding.get_or_insert_with(|| {
                    ["text/html", "application/xhtml+xml"].iter().any(is_html)
                });
            }
            _ => {}
        }
    }

    pub(super) fn href(&self) -> Option<&str> {
        self.href.as_deref()
    }

    pub(super) fn has_look_of_font(&self) -> bool {
        self.has_look_of_font
    }

    pub(super) fn has_html_encoding(&self) -> bool {
        self.has_html_encoding == Some(true)
    }

    /// Those that `element` may have, as they are written in its tag.
    pub(super) fn of(&self, element: Element) -> String {
        let mut written = String::new();
        let mut add = |name: &str, value: Option<&dyn fmt::Display>| {
            if let Some(value) = value {
                // Writing to a string cannot fail.
                let _ = write!(written, " {name}=\"{value}\"");
            }
        };
        fn shown<T: fmt::Display>(value: &Option<Option<T>>) -> Option<&dyn fmt::Display> {
            value
                .as_ref()?
                .as_ref()
                .map(|value| value as &dyn fmt::Display)
        }
        add("lang", shown(&self.language));
        add("dir", shown(&self.direction));
        if element.kind() == Kind::Cell {
            add("colspan", shown(&self.columns));
            add("rowspan", shown(&self.rows));
        }
        if element == Element::Th {
            add("scope", shown(&self.scope));
        }
        written
    }
}

impl Language {
    fn of(word: &str) -> Option<Self> {
        let is_part = |part: &str| {
            (1..=8).contains(&part.len()) && part.bytes().all(|byte| byte.is_ascii_alphanumeric())
        };
        (word.len() <= MAX_LANGUAGE_LEN && word.split('-').all(is_part))
            .then(|| Self(word.to_ascii_lowercase()))
    }
}

impl fmt::Display for Language {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl Span {
    fn of(word: &str) -> Option<Self> {
        let is_number = !word.is_empty() && word.bytes().all(|byte| byte.is_ascii_digit());
        // A number too long to be read is one above the limit.
        let number = is_number.then(|| word.parse().unwrap_or(u16::MAX))?;
        (number > 1).then_some(Self(number.min(MAX_SPAN)))
    }
}

impl fmt::Display for Span {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

/// A closed set of words, read without regard to case.
macro_rules! words {
    ($name:ident { $($variant:ident $word:literal,)+ }) => {
        impl $name {
            fn of(word: &str) -> Option<Self> {
                $(
                    if word.eq_ignore_ascii_case($word) {
                        return Some(Self::$variant);
                    }
                )+
                None
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(match self {
                    $(Self::$variant => $word,)+
                })
            }
        }
    };
}

words!(Direction {
    LeftToRight "ltr",
    RightToLeft "rtl",
    Auto "auto",
});

words!(Scope {
    Row "row",
    Column "col",
    RowGroup "rowgroup",
    ColumnGroup "colgroup",
});
