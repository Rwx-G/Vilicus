//! One DNS query and what is taken from an answer to it (RFC 1035): the addresses of one name, and nothing
//! else.
//!
//! The answer comes from the network, so it is read under fixed bounds, and what is outside them is
//! refused whole. No function calls itself. A compression pointer leads strictly before the place it is
//! read at and before the last one, so following them ends.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Bytes of the header.
const HEADER: usize = 12;

/// Longest name, its length bytes included.
const MAX_NAME: usize = 255;

/// Longest label.
const MAX_LABEL: usize = 63;

/// Most records in the answer section. A name with more addresses than this is no name the household's
/// services use; every one of them would be checked and might be dialled.
const MAX_ANSWERS: usize = 32;

/// Most aliases followed from the name asked to the one that has the addresses. Resolvers give up at
/// lengths between 8 and 16.
const MAX_ALIASES: usize = 8;

const CLASS_IN: u16 = 1;
const TYPE_CNAME: u16 = 5;

/// The two bits that say what a length byte is.
const POINTER: u8 = 0b1100_0000;

const RESPONSE: u16 = 1 << 15;
const OPCODE: u16 = 0b1111 << 11;
const TRUNCATED: u16 = 1 << 9;
const RECURSION_DESIRED: u16 = 1 << 8;
const RCODE: u16 = 0b1111;
const NO_ERROR: u16 = 0;
const NO_SUCH_NAME: u16 = 3;

/// The addresses asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Family {
    /// Type A.
    V4,
    /// Type AAAA.
    V6,
}

impl Family {
    const fn record_type(self) -> u16 {
        match self {
            Self::V4 => 1,
            Self::V6 => 28,
        }
    }

    fn address(self, data: &[u8]) -> Option<IpAddr> {
        match self {
            Self::V4 => <[u8; 4]>::try_from(data)
                .ok()
                .map(|bytes| Ipv4Addr::from(bytes).into()),
            Self::V6 => <[u8; 16]>::try_from(data)
                .ok()
                .map(|bytes| Ipv6Addr::from(bytes).into()),
        }
    }
}

/// A query, and the only thing that reads an answer to it.
#[derive(Clone, Debug)]
pub(crate) struct Query {
    bytes: Vec<u8>,
    name: Vec<u8>,
    family: Family,
}

/// What a message that came is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    /// The addresses of the name; none when it has none of the family.
    Addresses(Vec<IpAddr>),
    /// The name does not exist.
    NoSuchName,
    /// The answer is longer than a datagram: it is asked for again over TCP.
    Truncated,
    /// The server says that it cannot answer.
    ServerFailed,
    /// It answers this query, and is not well formed or beyond the bounds.
    Malformed,
    /// It answers another query, or none: whoever sent it, it is not looked at.
    NotOurs,
}

impl Query {
    /// The query with this `id` for the addresses of `host`, a host name in lowercase without its last
    /// dot. The name is absolute on the wire: no search list exists there. `None` when it is no name.
    pub(crate) fn new(id: u16, host: &str, family: Family) -> Option<Self> {
        let mut name = Vec::with_capacity(host.len() + 2);
        for label in host.split('.') {
            let length = u8::try_from(label.len()).ok()?;
            if length == 0 || label.len() > MAX_LABEL {
                return None;
            }
            name.push(length);
            name.extend(label.as_bytes());
        }
        name.push(0);
        if name.len() > MAX_NAME {
            return None;
        }
        let mut bytes = Vec::with_capacity(HEADER + name.len() + 4);
        for field in [id, RECURSION_DESIRED, 1, 0, 0, 0] {
            bytes.extend(field.to_be_bytes());
        }
        bytes.extend(&name);
        bytes.extend(family.record_type().to_be_bytes());
        bytes.extend(CLASS_IN.to_be_bytes());
        Some(Self {
            bytes,
            name,
            family,
        })
    }

    /// What is sent.
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Reads `message`.
    pub(crate) fn read(&self, message: &[u8]) -> Answer {
        let mut reader = Reader { message, at: 0 };
        let Some([id, flags, questions, answers, _, _]) = reader.header() else {
            return Answer::NotOurs;
        };
        // The question comes back as it was sent: a name in other letters, or compressed, is not ours.
        let is_ours = id == self.id()
            && flags & (RESPONSE | OPCODE) == RESPONSE
            && questions == 1
            && reader.take(self.question().len()) == Some(self.question());
        if !is_ours {
            return Answer::NotOurs;
        }
        if flags & TRUNCATED != 0 {
            return Answer::Truncated;
        }
        match flags & RCODE {
            NO_ERROR => self
                .addresses(reader, usize::from(answers))
                .map_or(Answer::Malformed, Answer::Addresses),
            NO_SUCH_NAME => Answer::NoSuchName,
            _ => Answer::ServerFailed,
        }
    }

    fn id(&self) -> u16 {
        u16::from_be_bytes([self.bytes[0], self.bytes[1]])
    }

    fn question(&self) -> &[u8] {
        &self.bytes[HEADER..]
    }

    /// The addresses in the answer section, whose records `reader` is at. An alias is followed only to a
    /// record of the same answer: the server asked is a recursive one, which gives the whole chain (RFC
    /// 1034 section 4.3.2), so a chain that leads out of the answer has no address and is not asked about.
    /// A record of any other name, type or class is left out.
    fn addresses(&self, mut reader: Reader<'_>, answers: usize) -> Option<Vec<IpAddr>> {
        if answers > MAX_ANSWERS {
            return None;
        }
        let records = (0..answers)
            .map(|_| reader.record(self.family))
            .collect::<Option<Vec<_>>>()?;
        let mut owner = &self.name;
        for _ in 0..=MAX_ALIASES {
            let of_owner = records.iter().filter(|(name, _)| name == owner);
            let mut alias = None;
            let mut addresses = Vec::new();
            for (_, data) in of_owner {
                match data {
                    Data::Address(address) if !addresses.contains(address) => {
                        addresses.push(*address);
                    }
                    Data::Alias(name) => alias = Some(name),
                    Data::Address(_) | Data::Other => {}
                }
            }
            match alias {
                Some(name) if addresses.is_empty() => owner = name,
                _ => return Some(addresses),
            }
        }
        None
    }
}

/// What a record holds, as far as it matters.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Data {
    Address(IpAddr),
    Alias(Vec<u8>),
    Other,
}

/// Reads a message from its start. Every read is within it or gives `None`.
#[derive(Clone, Copy)]
struct Reader<'a> {
    message: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let end = self.at.checked_add(count)?;
        let taken = self.message.get(self.at..end)?;
        self.at = end;
        Some(taken)
    }

    fn u16(&mut self) -> Option<u16> {
        let bytes = self.take(2)?;
        Some(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn header(&mut self) -> Option<[u16; HEADER / 2]> {
        let mut fields = [0; HEADER / 2];
        for field in &mut fields {
            *field = self.u16()?;
        }
        Some(fields)
    }

    /// The owner of the next record and its data.
    fn record(&mut self, family: Family) -> Option<(Vec<u8>, Data)> {
        let owner = self.name()?;
        let (record_type, class) = (self.u16()?, self.u16()?);
        let _time_to_live = self.take(4)?;
        let length = usize::from(self.u16()?);
        let start = self.at;
        let data = self.take(length)?;
        let data = if class != CLASS_IN {
            Data::Other
        } else if record_type == family.record_type() {
            Data::Address(family.address(data)?)
        } else if record_type == TYPE_CNAME {
            let mut alias = Self {
                message: self.message,
                at: start,
            };
            let name = alias.name()?;
            // The name is all there is in the record.
            if alias.at != self.at {
                return None;
            }
            Data::Alias(name)
        } else {
            Data::Other
        };
        Some((owner, data))
    }

    /// The name that begins here, uncompressed and in lowercase, its length bytes included.
    fn name(&mut self) -> Option<Vec<u8>> {
        let mut name = Vec::new();
        // Where the labels are read, which leaves this place at the first pointer.
        let mut labels = *self;
        // Every pointer leads before the start of the labels it ends.
        let mut start = self.at;
        let mut is_followed = false;
        loop {
            let length = labels.take(1)?[0];
            match length & POINTER {
                0 => {
                    let label = labels.take(usize::from(length))?;
                    name.push(length);
                    name.extend(label.iter().map(u8::to_ascii_lowercase));
                    if name.len() > MAX_NAME {
                        return None;
                    }
                    if length == 0 {
                        break;
                    }
                }
                POINTER => {
                    let low = labels.take(1)?[0];
                    let target = usize::from(u16::from_be_bytes([length & !POINTER, low]));
                    if !is_followed {
                        self.at = labels.at;
                        is_followed = true;
                    }
                    if target >= start || target < HEADER {
                        return None;
                    }
                    start = target;
                    labels.at = target;
                }
                _ => return None,
            }
        }
        if !is_followed {
            self.at = labels.at;
        }
        Some(name)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A name on the wire, uncompressed.
    pub(crate) fn wire_name(host: &str) -> Vec<u8> {
        let mut name = Vec::new();
        for label in host.split('.') {
            name.push(u8::try_from(label.len()).expect("a label"));
            name.extend(label.as_bytes());
        }
        name.push(0);
        name
    }

    pub(crate) fn record(owner: &[u8], record_type: u16, data: &[u8]) -> Vec<u8> {
        let mut record = owner.to_vec();
        record.extend(record_type.to_be_bytes());
        record.extend(CLASS_IN.to_be_bytes());
        record.extend(60u32.to_be_bytes());
        record.extend(u16::try_from(data.len()).expect("short").to_be_bytes());
        record.extend(data);
        record
    }

    /// The answer to `query` with these flags beside that of a response, and these records.
    pub(crate) fn answer(query: &[u8], flags: u16, records: &[Vec<u8>]) -> Vec<u8> {
        let mut message = query.to_vec();
        message[2..4].copy_from_slice(&(RESPONSE | RECURSION_DESIRED | flags).to_be_bytes());
        let count = u16::try_from(records.len()).expect("few");
        message[6..8].copy_from_slice(&count.to_be_bytes());
        message.extend(records.concat());
        message
    }

    /// The owner of a record that is the name asked: a pointer to the question.
    pub(crate) const ASKED: [u8; 2] = [POINTER, 12];

    pub(crate) const A: u16 = Family::V4.record_type();
    pub(crate) const AAAA: u16 = Family::V6.record_type();
    pub(crate) const CNAME: u16 = TYPE_CNAME;
    pub(crate) const TC: u16 = TRUNCATED;
    pub(crate) const NXDOMAIN: u16 = NO_SUCH_NAME;
    pub(crate) const SERVFAIL: u16 = 2;

    fn query() -> Query {
        Query::new(0x1234, "www.example.org", Family::V4).expect("a query")
    }

    fn addresses(texts: &[&str]) -> Answer {
        Answer::Addresses(texts.iter().map(|text| text.parse().expect("ip")).collect())
    }

    fn read(records: &[Vec<u8>]) -> Answer {
        let query = query();
        query.read(&answer(query.bytes(), 0, records))
    }

    #[test]
    fn a_query_asks_for_the_absolute_name() {
        let query = query();
        let mut expected = vec![0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        expected.extend(b"\x03www\x07example\x03org\x00\x00\x01\x00\x01");
        assert_eq!(query.bytes(), expected);
        let label = "a".repeat(MAX_LABEL);
        let longest = [&label[..], &label, &label, &label[..61]].join(".");
        assert_eq!(longest.len(), 253);
        assert!(Query::new(1, &longest, Family::V6).is_some());
        for host in [
            "",
            ".",
            "a..b",
            "a.",
            &"a".repeat(64),
            &format!("{longest}a"),
        ] {
            assert!(Query::new(1, host, Family::V6).is_none(), "{host}");
        }
    }

    #[test]
    fn the_addresses_of_the_name_are_taken_once_each() {
        let one = record(&ASKED, A, &[9, 9, 9, 9]);
        let two = record(&wire_name("WWW.Example.ORG"), A, &[1, 1, 1, 1]);
        assert_eq!(
            read(&[one.clone(), two, one]),
            addresses(&["9.9.9.9", "1.1.1.1"])
        );
        assert_eq!(read(&[]), addresses(&[]));
        let query = Query::new(1, "www.example.org", Family::V6).expect("a query");
        let six = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let message = answer(query.bytes(), 0, &[record(&ASKED, AAAA, &six)]);
        assert_eq!(query.read(&message), addresses(&["2001:db8::1"]));
    }

    #[test]
    fn a_record_of_another_name_type_or_class_gives_no_address() {
        let mut chaos = record(&ASKED, A, &[9, 9, 9, 9]);
        chaos[5] = 3;
        assert_eq!(
            read(&[
                record(&wire_name("evil.example.org"), A, &[6, 6, 6, 6]),
                record(&ASKED, AAAA, &[6; 16]),
                record(&ASKED, 16, b"text"),
                chaos,
            ]),
            addresses(&[])
        );
    }

    #[test]
    fn aliases_are_followed_within_the_answer_in_any_order() {
        let alias = |from: &str, to: &str| record(&wire_name(from), CNAME, &wire_name(to));
        let host = |name: &str| record(&wire_name(name), A, &[9, 9, 9, 9]);
        assert_eq!(
            read(&[
                host("c.test"),
                alias("b.test", "c.test"),
                alias("www.example.org", "B.test")
            ]),
            addresses(&["9.9.9.9"])
        );
        // One that leads out of the answer has no address, and neither has a loop an end.
        let out = [alias("www.example.org", "b.test"), host("c.test")];
        assert_eq!(read(&out), addresses(&[]));
        let own = alias("www.example.org", "www.example.org");
        assert_eq!(read(&[own]), Answer::Malformed);
        assert_eq!(
            read(&[
                alias("www.example.org", "b.test"),
                alias("b.test", "www.example.org")
            ]),
            Answer::Malformed
        );
        let chain = |length: usize| {
            let name = |step| match step {
                0 => "www.example.org".to_owned(),
                step => format!("s{step}.test"),
            };
            let mut records: Vec<_> = (0..length)
                .map(|step| alias(&name(step), &name(step + 1)))
                .collect();
            records.push(host(&name(length)));
            read(&records)
        };
        assert_eq!(chain(MAX_ALIASES), addresses(&["9.9.9.9"]));
        assert_eq!(chain(MAX_ALIASES + 1), Answer::Malformed);
    }

    #[test]
    fn a_message_that_answers_something_else_is_not_ours() {
        let query = query();
        let good = answer(query.bytes(), 0, &[record(&ASKED, A, &[9, 9, 9, 9])]);
        assert_eq!(query.read(&good), addresses(&["9.9.9.9"]));
        let with = |at: usize, value: u8| {
            let mut message = good.clone();
            message[at] = value;
            message
        };
        let question_end = query.bytes().len();
        for (what, message) in [
            ("another id", with(1, 0x35)),
            ("a query", with(2, 1)),
            ("another opcode", with(2, 0x81 | 0x10)),
            ("two questions", with(5, 2)),
            ("no question", with(5, 0)),
            ("another name", with(HEADER + 1, b'x')),
            ("the name in other letters", with(HEADER + 1, b'W')),
            ("another type", with(question_end - 3, 28)),
            ("another class", with(question_end - 1, 3)),
            ("half a header", good[..HEADER - 1].to_vec()),
            ("half a question", good[..question_end - 1].to_vec()),
        ] {
            assert_eq!(query.read(&message), Answer::NotOurs, "{what}");
        }
    }

    #[test]
    fn what_the_server_says_beside_addresses() {
        let query = query();
        for (flags, expected) in [
            (TC, Answer::Truncated),
            (NXDOMAIN, Answer::NoSuchName),
            (SERVFAIL, Answer::ServerFailed),
            (5, Answer::ServerFailed),
        ] {
            assert_eq!(query.read(&answer(query.bytes(), flags, &[])), expected);
        }
    }

    /// A pointer to itself, onwards, to a pointer that comes back, into the header, and a reserved form.
    #[test]
    fn pointers_lead_strictly_backwards() {
        let query = query();
        let at = u8::try_from(query.bytes().len()).expect("short");
        for owner in [
            vec![POINTER, at],
            vec![POINTER, at + 2],
            vec![1, b'a', POINTER, at],
            vec![1, b'a', POINTER, at + 2],
            vec![POINTER, 0],
            vec![POINTER, 11],
            vec![POINTER | 0x3f, 0xff],
            vec![0x40, 0],
            vec![0x80, 0],
        ] {
            assert_eq!(
                read(&[record(&owner, A, &[9, 9, 9, 9])]),
                Answer::Malformed,
                "{owner:?}"
            );
        }
        // Each leads back, and together they make a name longer than any.
        let mut records = vec![record(&ASKED, 16, &[0; 1])];
        let mut previous = 12;
        let mut offset = query.bytes().len() + records[0].len();
        for _ in 0..8 {
            let mut owner = vec![40];
            owner.extend([b'a'; 40]);
            owner.extend((0xc000u16 | u16::try_from(previous).expect("near")).to_be_bytes());
            previous = offset;
            let one = record(&owner, 16, &[]);
            offset += one.len();
            records.push(one);
        }
        assert_eq!(read(&records), Answer::Malformed);
    }

    #[test]
    fn a_record_that_lies_about_its_length_refuses_the_answer() {
        assert_eq!(read(&[record(&ASKED, A, &[9, 9, 9])]), Answer::Malformed);
        assert_eq!(read(&[record(&ASKED, A, &[9; 16])]), Answer::Malformed);
        let mut long_alias = wire_name("b.test");
        long_alias.push(0);
        assert_eq!(
            read(&[record(&ASKED, CNAME, &long_alias)]),
            Answer::Malformed
        );
        let query = query();
        let mut fewer = answer(query.bytes(), 0, &[record(&ASKED, A, &[9, 9, 9, 9])]);
        fewer[7] = 2;
        assert_eq!(query.read(&fewer), Answer::Malformed);
    }

    #[test]
    fn an_answer_has_so_many_records() {
        let records = |count: usize| -> Vec<_> {
            (0..count)
                .map(|last| record(&ASKED, A, &[9, 9, 9, u8::try_from(last).expect("few")]))
                .collect()
        };
        assert!(matches!(
            read(&records(MAX_ANSWERS)),
            Answer::Addresses(found) if found.len() == MAX_ANSWERS
        ));
        assert_eq!(read(&records(MAX_ANSWERS + 1)), Answer::Malformed);
    }

    /// Every cut of an answer, and every value of every byte of it: none panics, and none that is ours
    /// gives an address out of the message.
    #[test]
    fn no_change_of_an_answer_makes_the_reader_panic() {
        let query = query();
        let message = answer(
            query.bytes(),
            0,
            &[
                record(&ASKED, CNAME, &wire_name("b.test")),
                record(&wire_name("b.test"), A, &[9, 9, 9, 9]),
            ],
        );
        for end in 0..message.len() {
            assert_ne!(query.read(&message[..end]), addresses(&["9.9.9.9"]));
        }
        for at in 0..message.len() {
            for value in 0..=u8::MAX {
                let mut changed = message.clone();
                changed[at] = value;
                query.read(&changed);
            }
        }
    }
}
