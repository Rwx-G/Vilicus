//! Writes the elements and the text of external HTML so that a browser reads the tree that was meant (see
//! [`super`]). Each rule here is one of the HTML standard, "The rules for parsing tokens in HTML content" (13.2.6.4),
//! done before a browser has to do it.

use vilicus_proto::client::{ExternalLink, normalized};

use super::Shown;
use super::tags::{Attributes, Element, Kind};

/// The most elements that hold one another. The parts of a table count, and one more than fits still gets its parts.
/// `[ASSUMPTION]`: browsers begin to flatten what is deeper than some hundreds, and no text is that deep.
pub(super) const MAX_DEPTH: usize = 100;

/// The parts of a table between it and what a cell holds: a section, a row and a cell.
const TABLE_PARTS: usize = 3;

/// The most bytes written. `[ASSUMPTION]`: what is read can be written longer, by the characters that are escaped and
/// the end tags that are missing.
pub(super) const MAX_LEN: usize = 1024 * 1024;

/// Room for the end tags of all that can be open, and for the parts of a table that are added.
const END_LEN: usize = (MAX_DEPTH + 2 * TABLE_PARTS) * "</blockquote>".len();

/// The most links told. `[ASSUMPTION]`.
pub(super) const MAX_LINKS: usize = 500;

/// The longest address told, once in ASCII. `[ASSUMPTION]`: browsers go further, and nobody reads this one.
const MAX_ADDRESS_LEN: usize = 4096;

/// The most characters told of what is shown for a link. `[ASSUMPTION]`.
const MAX_LINK_TEXT: usize = 100;

/// How many blocks in a mark an end tag of it gets through in a browser ("adoption agency algorithm", 13.2.6.4.7).
const BLOCKS_OF_MARK: usize = 7;

/// What is written so far.
#[derive(Default)]
pub(super) struct Tree {
    html: String,
    /// The elements that are open, the outermost first.
    open: Vec<Element>,
    links: Vec<ExternalLink>,
    /// For each `a` that is open, the link its text is for.
    links_open: Vec<Option<usize>>,
    /// The link that is open and not written, since too much is open around it, with what its text is for.
    link_unwritten: Option<Option<usize>>,
    is_cut: bool,
    misses_links: bool,
    is_full: bool,
    /// The last tag was that of a `pre`, after which a browser leaves out one line break.
    is_after_pre: bool,
    /// Where the content of the last `pre` begins.
    pre_begins: Option<usize>,
    /// Whether other elements may be open in a browser: some did not fit, or are placed or go on otherwise there.
    may_differ: bool,
    /// How many elements stayed open through the last tag.
    kept: usize,
}

impl Tree {
    /// A tree of text of which a part `is_cut` already.
    pub(super) fn new(is_cut: bool) -> Self {
        Self {
            is_cut,
            ..Self::default()
        }
    }

    /// Something that the content says is not shown.
    pub(super) fn cut(&mut self) {
        self.is_cut = true;
    }

    /// Whether nothing more fits.
    pub(super) fn is_full(&self) -> bool {
        self.is_full
    }

    pub(super) fn finished(mut self) -> Shown {
        self.end_unwritten_link();
        self.close_to(0);
        let mut links = self.links;
        for link in &mut links {
            link.shown = normalized(link.shown.trim_end());
        }
        Shown {
            html: self.html,
            links,
            is_whole: !self.is_cut,
            has_all_links: !self.misses_links,
        }
    }

    /// Something that is not written stood here.
    pub(super) fn other(&mut self) {
        self.is_after_pre = false;
    }

    /// An element that is not written begins here, and what it holds is.
    pub(super) fn other_begins(&mut self) {
        self.other();
        // Some end the paragraph they are in.
        self.may_differ |= self.open.contains(&Element::P);
    }

    /// How many elements are open.
    pub(super) fn depth(&self) -> usize {
        self.open.len()
    }

    /// How many of them were open before the last tag that is written.
    pub(super) fn kept(&self) -> usize {
        self.kept
    }

    /// An element of another language stood here, or stands here from now on.
    pub(super) fn foreign(&mut self) {
        self.other();
        // A browser puts it before the table.
        self.may_differ |= self.is_in_table_alone();
    }

    pub(super) fn start(&mut self, element: Element, attributes: &Attributes) {
        self.is_after_pre = false;
        self.kept = self.open.len();
        match element.kind() {
            Kind::Caption
            | Kind::Columns
            | Kind::Column
            | Kind::Section
            | Kind::Row
            | Kind::Cell => {
                self.start_part(element, attributes);
                return;
            }
            Kind::Link => {
                self.end_unwritten_link();
                self.close_link();
            }
            _ => {}
        }
        let is_link = element.kind() == Kind::Link;
        let link = attributes.href().filter(|_| is_link);
        let link = link.and_then(|address| self.link(address));
        self.enter_flow();
        self.make_way(element.kind());
        if self.open.len() >= MAX_DEPTH {
            // Its text is shown, in the element that is open.
            self.may_differ = true;
            if is_link {
                self.link_unwritten = Some(link);
            }
            return;
        }
        self.write(element, &attributes.of(element));
        if is_link {
            self.links_open.push(link);
        }
        if element == Element::Pre {
            self.is_after_pre = true;
            self.pre_begins = Some(self.html.len());
        }
    }

    /// An area of an image: the image is not shown, and where it led is told.
    pub(super) fn area(&mut self, attributes: &Attributes) {
        self.other();
        if let Some(address) = attributes.href() {
            let link = self.link(address);
            self.end_link(link);
        }
    }

    pub(super) fn end(&mut self, element: Element) {
        self.is_after_pre = false;
        self.kept = self.open.len();
        if element.kind() == Kind::Link && self.end_unwritten_link() {
            return;
        }
        if let Some(index) = self.ended_by(element) {
            self.close_to(index);
        } else if self.blocks_in_mark(element).is_some() {
            self.may_differ = true;
        }
    }

    /// Whether the end tag of `element` would end one that is open, and with it an element of another language that
    /// begins here: one there that `has_html` in it keeps all but the parts of a table from being ended.
    pub(super) fn would_end(&self, element: Element, has_html: bool) -> bool {
        let is_of_table = matches!(
            element.kind(),
            Kind::Table | Kind::Caption | Kind::Columns | Kind::Section | Kind::Row | Kind::Cell
        );
        let is_ended = self.ended_by(element).is_some() || self.blocks_in_mark(element).is_some();
        (is_of_table || !has_html) && is_ended
    }

    /// Whether what [`Tree::would_end`] says of `element` is what a browser does.
    pub(super) fn is_sure_of(&self, element: Element) -> bool {
        let blocks = self.blocks_in_mark(element);
        !self.may_differ && blocks.is_none_or(|blocks| blocks < BLOCKS_OF_MARK)
    }

    /// How many elements at most are blocks in the open mark `element`, if it is one whose end tag a browser takes
    /// through them: it ends all else that is in the mark.
    fn blocks_in_mark(&self, element: Element) -> Option<usize> {
        let is_taken_through = matches!(
            element,
            Element::A
                | Element::B
                | Element::Code
                | Element::Em
                | Element::I
                | Element::S
                | Element::Small
                | Element::Strong
                | Element::U
        );
        let holds_it =
            |open: &&Element| !matches!(open.kind(), Kind::Table | Kind::Caption | Kind::Cell);
        let mut around = self.open.iter().rev().take_while(holds_it);
        around
            .position(|open| *open == element)
            .filter(|_| is_taken_through)
    }

    /// Whether what is open may be something else in a browser.
    pub(super) fn may_differ(&self) -> bool {
        self.may_differ
    }

    /// The open element that the end tag of `element` ends, by its place.
    fn ended_by(&self, element: Element) -> Option<usize> {
        let kind = element.kind();
        let is_part = matches!(
            kind,
            Kind::Caption | Kind::Columns | Kind::Section | Kind::Row | Kind::Cell
        );
        for (index, open) in self.open.iter().enumerate().rev() {
            let is_it = *open == element || (kind == Kind::Heading && open.kind() == Kind::Heading);
            if is_it {
                return Some(index);
            }
            let ends_the_search = match open.kind() {
                // What is around a table is not ended in it.
                Kind::Table => true,
                Kind::Caption | Kind::Columns | Kind::Section | Kind::Row | Kind::Cell => {
                    !is_part && kind != Kind::Table
                }
                Kind::List if kind == Kind::Item => *open != Element::Dl,
                Kind::Inline | Kind::Link => false,
                // The mark goes on, as in a browser, for what the block still holds.
                _ => matches!(kind, Kind::Inline | Kind::Link),
            };
            if ends_the_search {
                return None;
            }
        }
        None
    }

    pub(super) fn text(&mut self, text: &str) {
        let text = if std::mem::take(&mut self.is_after_pre) {
            text.strip_prefix('\n').unwrap_or(text)
        } else {
            text
        };
        if self.is_in_table_alone() {
            // A browser puts text that is right in a table before the table, spaces apart.
            if text
                .chars()
                .all(|character| is_space(character) || is_left_out(character))
            {
                return;
            }
            self.enter_flow();
        }
        for character in text.chars().filter(|character| !is_left_out(*character)) {
            // From a reference: a browser would read one that is written as a line break.
            let character = if character == '\r' { '\n' } else { character };
            if !self.has_room(MAX_CHARACTER_LEN) {
                return;
            }
            if character == '\n' && self.pre_begins == Some(self.html.len()) {
                self.html.push('\n');
            }
            match character {
                '&' => self.html.push_str("&amp;"),
                '<' => self.html.push_str("&lt;"),
                '>' => self.html.push_str("&gt;"),
                '"' => self.html.push_str("&quot;"),
                character => self.html.push(character),
            }
            self.link_text(character);
        }
    }

    /// Whether `more` bytes fit, with all the end tags after them. When they do not, nothing is written any more.
    fn has_room(&mut self, more: usize) -> bool {
        if self.html.len() + more + END_LEN > MAX_LEN {
            self.is_full = true;
            self.is_cut = true;
        }
        !self.is_full
    }

    fn write(&mut self, element: Element, attributes: &str) {
        if !self.has_room(element.name().len() + attributes.len() + "<>".len()) {
            return;
        }
        self.html.push('<');
        self.html.push_str(element.name());
        self.html.push_str(attributes);
        self.html.push('>');
        if !matches!(element.kind(), Kind::Void | Kind::Rule | Kind::Column) {
            self.open.push(element);
        }
    }

    /// Ends what is open beyond the first `count` elements.
    fn close_to(&mut self, count: usize) {
        if self.open.len() > count {
            self.end_unwritten_link();
        }
        while self.open.len() > count {
            let Some(element) = self.open.pop() else {
                return;
            };
            self.html.push_str("</");
            self.html.push_str(element.name());
            self.html.push('>');
            self.kept = self.kept.min(self.open.len());
            // A browser begins a mark again that ends with what holds it.
            let is_mark = matches!(element.kind(), Kind::Inline | Kind::Link);
            self.may_differ |= is_mark && self.open.len() > count;
            if element == Element::A {
                let link = self.links_open.pop().flatten();
                self.end_link(link);
            }
        }
    }

    /// Whether what is open last is a table or a part of one that holds no text.
    fn is_in_table_alone(&self) -> bool {
        let last = self.open.last().map(|element| element.kind());
        matches!(
            last,
            Some(Kind::Table | Kind::Columns | Kind::Section | Kind::Row)
        )
    }

    /// Adds the parts of a table that are missing around what is not a part of one: a browser would put it before
    /// the table.
    fn enter_flow(&mut self) {
        if self.is_in_table_alone() {
            self.may_differ = true;
            self.start_part(Element::Td, &Attributes::default());
        }
    }

    /// A part of the table that is open, in the parts it has to be in. Without a table it is left out.
    fn start_part(&mut self, element: Element, attributes: &Attributes) {
        let is_table = |open: &Element| *open == Element::Table;
        let Some(table) = self.open.iter().rposition(is_table) else {
            return;
        };
        let section = table + 1;
        let row = section + 1;
        let is_there = |tree: &Self, index: usize, kind: Kind| {
            tree.open.get(index).map(|element| element.kind()) == Some(kind)
        };
        match element.kind() {
            Kind::Column if is_there(self, section, Kind::Columns) => {}
            Kind::Column => {
                self.close_to(section);
                self.write(Element::Colgroup, "");
            }
            Kind::Row | Kind::Cell => {
                if !is_there(self, section, Kind::Section) {
                    self.close_to(section);
                    self.write(Element::Tbody, "");
                }
                if element.kind() == Kind::Row {
                    self.close_to(row);
                } else if is_there(self, row, Kind::Row) {
                    self.close_to(row + 1);
                } else {
                    self.write(Element::Tr, "");
                }
            }
            _ => self.close_to(section),
        }
        self.write(element, &attributes.of(element));
    }

    /// Ends what a browser would end as something of `kind` begins.
    fn make_way(&mut self, kind: Kind) {
        match kind {
            Kind::Void | Kind::Inline | Kind::Link => return,
            Kind::Item | Kind::Term => {
                let before = |open: &Element| open.kind() == kind;
                // Only a block and a paragraph are looked through.
                self.close_last(before, |open| {
                    matches!(open.kind(), Kind::Inline | Kind::Link | Kind::Paragraph)
                        || *open == Element::Div
                });
            }
            _ => {}
        }
        self.close_last(
            |open| *open == Element::P,
            |open| !matches!(open.kind(), Kind::Table | Kind::Caption | Kind::Cell),
        );
        if kind == Kind::Heading
            && let Some(last) = self.open.last()
            && last.kind() == Kind::Heading
        {
            self.close_to(self.open.len() - 1);
        }
    }

    /// Ends the last element that `is_it`, if all that is open in it `is_passed`.
    fn close_last(
        &mut self,
        is_it: impl Fn(&Element) -> bool,
        is_passed: impl Fn(&Element) -> bool,
    ) {
        for (index, open) in self.open.iter().enumerate().rev() {
            if is_it(open) {
                self.close_to(index);
                return;
            }
            if !is_passed(open) {
                return;
            }
        }
    }

    /// Ends the `a` that is open: a browser takes one in another apart, unless a cell is between them.
    fn close_link(&mut self) {
        let mut in_it = self.open.iter().rev();
        let mut in_it = in_it.by_ref().take_while(|open| **open != Element::A);
        // It leaves open the blocks that are in it.
        self.may_differ |= in_it.any(|open| open.kind() != Kind::Inline);
        self.close_last(
            |open| *open == Element::A,
            |open| !matches!(open.kind(), Kind::Caption | Kind::Cell),
        );
    }

    /// Keeps the link to `address`, and says which it is. One to a place in the same content leads nowhere here.
    fn link(&mut self, address: &str) -> Option<usize> {
        let address = as_read(address);
        if address.starts_with('#') || address.is_empty() {
            return None;
        }
        if self.links.len() >= MAX_LINKS {
            self.misses_links = true;
            return None;
        }
        self.links.push(ExternalLink {
            shown: String::new(),
            address: (address.len() <= MAX_ADDRESS_LEN).then_some(address),
        });
        Some(self.links.len() - 1)
    }

    /// Ends the text of `link`. One without any that leads where another does tells nothing, and gives its place back:
    /// such links would else leave no room for the others.
    fn end_link(&mut self, link: Option<usize>) {
        let Some(index) = link.filter(|index| index + 1 == self.links.len()) else {
            return;
        };
        let is_told = |link: &ExternalLink| {
            let same = |other: &ExternalLink| other.address == link.address;
            link.shown.is_empty() && link.address.is_some() && self.links[..index].iter().any(same)
        };
        if self.links.last().is_some_and(is_told) {
            self.links.pop();
        }
    }

    /// Ends the link that is not written, and says whether there was one.
    fn end_unwritten_link(&mut self) -> bool {
        let link = self.link_unwritten.take();
        if let Some(link) = link {
            self.end_link(link);
        }
        link.is_some()
    }

    /// Adds `character` to the text of the link that is open.
    fn link_text(&mut self, character: char) {
        let open = self.link_unwritten.or(self.links_open.last().copied());
        let Some(Some(index)) = open else {
            return;
        };
        let Some(link) = self.links.get_mut(index) else {
            return;
        };
        let count = link.shown.chars().count();
        if count > MAX_LINK_TEXT || shows_nothing(character) {
            return;
        }
        if count == MAX_LINK_TEXT {
            link.shown.push('\u{2026}');
        } else if !character.is_whitespace() {
            link.shown.push(character);
        } else if !link.shown.is_empty() && !link.shown.ends_with(' ') {
            link.shown.push(' ');
        }
    }
}

/// The longest that one character becomes: `&quot;`, and the line break that may go before one.
const MAX_CHARACTER_LEN: usize = "&quot;".len();

/// The spaces of HTML.
fn is_space(character: char) -> bool {
    matches!(character, '\t' | '\n' | '\u{c}' | '\r' | ' ')
}

/// Control characters have nothing to show, and browsers do not agree on what becomes of them.
fn is_left_out(character: char) -> bool {
    character.is_control() && !matches!(character, '\t' | '\n' | '\r')
}

/// Whether `character` is not seen itself, and may change how those around it are shown: the text of a link stands
/// beside texts of the client, which says so when there is none to see. These are what Unicode has no glyph for
/// (Default_Ignorable_Code_Point), the marks of annotations, and the pattern of Braille without a dot.
fn shows_nothing(character: char) -> bool {
    matches!(
        character,
        '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}'
            | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}'
            | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
    ) || (character.is_control() && !character.is_whitespace())
}

/// `address` as a browser takes it out of the attribute (WHATWG URL, "basic URL parser"): without the spaces and
/// control characters around it and without the line breaks and tabs in it. What is not printable ASCII is
/// percent-encoded, which a browser does too, or undoes in the name of a host, so that the address stays the same.
fn as_read(address: &str) -> String {
    let around = |character: char| character <= ' ';
    let mut read = String::with_capacity(address.len());
    for character in address.trim_matches(around).chars() {
        match character {
            '\t' | '\n' | '\r' => {}
            '!'..='~' => read.push(character),
            other => {
                for byte in other.encode_utf8(&mut [0; 4]).bytes() {
                    // Writing to a string cannot fail.
                    let _ = std::fmt::Write::write_fmt(&mut read, format_args!("%{byte:02X}"));
                }
            }
        }
    }
    read
}
