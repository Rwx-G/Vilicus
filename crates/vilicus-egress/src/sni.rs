//! The ClientHello of a tunnel: it must name the CONNECT host in SNI and carry no Encrypted Client
//! Hello extension. The first record of a tunnel is one, and whichever follows is held to the same
//! (`handshake`).
//!
//! This narrows domain fronting by SNI. It cannot see the HTTP Host header, which is encrypted,
//! so a front end that routes on the Host header can still be fronted (D134, R54).
//! The parser reads only what it needs and refuses anything it does not understand.

/// TLS record header length.
pub(crate) const RECORD_HEADER: usize = 5;
/// Largest TLS plaintext record body (RFC 8446 section 5.1).
pub(crate) const MAX_RECORD_BODY: usize = 16_384;

/// The type of a handshake record, among those of TLS: ChangeCipherSpec is the first, application data the
/// last.
pub(crate) const HANDSHAKE: u8 = 22;
const RECORD_TYPES: std::ops::RangeInclusive<u8> = 20..=23;
/// What encryption may add to a record (RFC 5246 section 6.2.3), more than TLS 1.3 allows.
const MAX_EXPANSION: usize = 2048;
const HANDSHAKE_CLIENT_HELLO: u8 = 1;
const EXTENSION_SERVER_NAME: u16 = 0;
const EXTENSION_ENCRYPTED_CLIENT_HELLO: u16 = 0xfe0d;
const NAME_TYPE_HOST: u8 = 0;

/// The type of the record that `header` begins, and how many bytes it occupies.
pub(crate) fn record(header: &[u8; RECORD_HEADER]) -> Result<(u8, usize), &'static str> {
    let [kind, major, _, length @ ..] = *header;
    if !RECORD_TYPES.contains(&kind) || major != 3 {
        return Err("not a TLS record");
    }
    let body = usize::from(u16::from_be_bytes(length));
    let is_possible = if kind == HANDSHAKE {
        (1..=MAX_RECORD_BODY).contains(&body)
    } else {
        body <= MAX_RECORD_BODY + MAX_EXPANSION
    };
    if !is_possible {
        return Err("TLS record length out of range");
    }
    Ok((kind, RECORD_HEADER + body))
}

/// How many bytes the first record occupies, once its header is known. `Err` when the bytes do
/// not start a TLS handshake record of a valid size.
pub(crate) fn record_length(header: &[u8; RECORD_HEADER]) -> Result<usize, &'static str> {
    match record(header)? {
        (HANDSHAKE, length) => Ok(length),
        _ => Err("first record in the tunnel is not a TLS handshake record"),
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        if self.bytes.len() < n {
            return Err("truncated ClientHello");
        }
        let (head, rest) = self.bytes.split_at(n);
        self.bytes = rest;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, &'static str> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, &'static str> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn vector8(&mut self) -> Result<&'a [u8], &'static str> {
        let n = usize::from(self.u8()?);
        self.take(n)
    }

    fn vector16(&mut self) -> Result<&'a [u8], &'static str> {
        let n = usize::from(self.u16()?);
        self.take(n)
    }

    /// Ends the reading: what another reader could take another way is refused.
    fn end(&self) -> Result<(), &'static str> {
        if self.bytes.is_empty() {
            Ok(())
        } else {
            Err("bytes left over in a ClientHello")
        }
    }
}

/// Checks a complete record (header included), which must be one ClientHello, against the CONNECT host.
pub(crate) fn check_client_hello(record: &[u8], host: &str) -> Result<(), &'static str> {
    let mut reader = Reader {
        bytes: record.get(RECORD_HEADER..).ok_or("truncated record")?,
    };
    if reader.u8()? != HANDSHAKE_CLIENT_HELLO {
        return Err("first handshake message is not a ClientHello");
    }
    let length = reader.take(3)?;
    let length =
        usize::from(length[0]) << 16 | usize::from(length[1]) << 8 | usize::from(length[2]);
    let mut hello = Reader {
        bytes: reader
            .take(length)
            .map_err(|_| "ClientHello spans several records")?,
    };
    reader.end()?;
    hello.take(2 + 32)?;
    hello.vector8()?;
    hello.vector16()?;
    hello.vector8()?;
    let mut extensions = Reader {
        bytes: hello.vector16()?,
    };
    hello.end()?;
    let mut server_name = None;
    while !extensions.bytes.is_empty() {
        let kind = extensions.u16()?;
        let data = extensions.vector16()?;
        match kind {
            EXTENSION_ENCRYPTED_CLIENT_HELLO => return Err("Encrypted Client Hello offered"),
            EXTENSION_SERVER_NAME => {
                if server_name.is_some() {
                    return Err("duplicate server_name extension");
                }
                let mut extension = Reader { bytes: data };
                let mut list = Reader {
                    bytes: extension.vector16()?,
                };
                extension.end()?;
                if list.u8()? != NAME_TYPE_HOST {
                    return Err("server_name is not a host name");
                }
                let name = list.vector16()?;
                if !list.bytes.is_empty() {
                    return Err("several server names");
                }
                server_name = Some(name);
            }
            _ => {}
        }
    }
    let name = server_name.ok_or("no SNI host name")?;
    if name.eq_ignore_ascii_case(host.as_bytes()) {
        Ok(())
    } else {
        Err("SNI does not match the CONNECT host")
    }
}

/// ClientHello records for the tests.
#[cfg(test)]
pub(crate) mod test_support {
    use super::{
        EXTENSION_ENCRYPTED_CLIENT_HELLO, EXTENSION_SERVER_NAME, HANDSHAKE, HANDSHAKE_CLIENT_HELLO,
        NAME_TYPE_HOST,
    };

    fn vector16(body: &[u8]) -> Vec<u8> {
        let mut out = u16::try_from(body.len()).unwrap().to_be_bytes().to_vec();
        out.extend_from_slice(body);
        out
    }

    /// A minimal TLS 1.3 style ClientHello record.
    pub(crate) fn client_hello(sni: Option<&str>, ech: bool) -> Vec<u8> {
        let mut extensions = Vec::new();
        if let Some(name) = sni {
            extensions.extend(server_names(&[(NAME_TYPE_HOST, name)]));
        }
        if ech {
            extensions.extend(EXTENSION_ENCRYPTED_CLIENT_HELLO.to_be_bytes());
            extensions.extend(vector16(&[0, 1, 2, 3]));
        }
        with_extensions(extensions)
    }

    /// A `server_name` extension with these names, each with its type.
    pub(crate) fn server_names(names: &[(u8, &str)]) -> Vec<u8> {
        let mut list = Vec::new();
        for (kind, name) in names {
            list.push(*kind);
            list.extend(vector16(name.as_bytes()));
        }
        let mut extension = EXTENSION_SERVER_NAME.to_be_bytes().to_vec();
        extension.extend(vector16(&vector16(&list)));
        extension
    }

    pub(crate) fn with_extensions(mut extensions: Vec<u8>) -> Vec<u8> {
        extensions.extend(0x002b_u16.to_be_bytes());
        extensions.extend(vector16(&[2, 3, 4]));
        let mut hello = vec![3, 3];
        hello.extend([7_u8; 32]);
        hello.push(0);
        hello.extend(vector16(&[0x13, 0x01]));
        hello.extend([1, 0]);
        hello.extend(vector16(&extensions));
        let mut handshake = vec![HANDSHAKE_CLIENT_HELLO];
        handshake.extend(&u32::try_from(hello.len()).unwrap().to_be_bytes()[1..]);
        handshake.extend(hello);
        let mut record = vec![HANDSHAKE, 3, 1];
        record.extend(vector16(&handshake));
        record
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{client_hello, server_names, with_extensions};
    use super::*;

    #[test]
    fn matching_sni_passes_case_insensitively() {
        assert_eq!(
            check_client_hello(&client_hello(Some("allowed.test"), false), "allowed.test"),
            Ok(())
        );
        assert_eq!(
            check_client_hello(&client_hello(Some("Allowed.TEST"), false), "allowed.test"),
            Ok(())
        );
    }

    #[test]
    fn fronting_ech_and_malformed_hellos_are_refused() {
        let cases = [
            (
                client_hello(Some("forbidden.test"), false),
                "does not match",
            ),
            (
                client_hello(Some("allowed.test"), true),
                "Encrypted Client Hello",
            ),
            (client_hello(None, false), "no SNI"),
            (
                client_hello(Some("allowed.test.forbidden.test"), false),
                "does not match",
            ),
        ];
        for (record, reason) in cases {
            let error = check_client_hello(&record, "allowed.test").unwrap_err();
            assert!(error.contains(reason), "{error}");
        }
        let full = client_hello(Some("allowed.test"), false);
        assert!(check_client_hello(&full[..full.len() - 3], "allowed.test").is_err());
        let mut split = full.clone();
        split[4] -= 10;
        assert!(check_client_hello(&split[..split.len() - 10], "allowed.test").is_err());
    }

    /// Each names the host first: another reader could take the other name.
    #[test]
    fn a_hello_with_more_than_one_name_is_refused() {
        let host = (NAME_TYPE_HOST, "allowed.test");
        let other = (NAME_TYPE_HOST, "forbidden.test");
        let twice = [server_names(&[host]), server_names(&[host])].concat();
        for (extensions, reason) in [
            (twice, "duplicate server_name"),
            (server_names(&[host, other]), "several server names"),
            (server_names(&[(1, "allowed.test")]), "not a host name"),
        ] {
            let refused = check_client_hello(&with_extensions(extensions), "allowed.test");
            assert!(refused.unwrap_err().contains(reason), "{reason}");
        }
    }

    #[test]
    fn record_headers_are_checked() {
        let full = client_hello(Some("allowed.test"), false);
        let header: [u8; RECORD_HEADER] = full[..RECORD_HEADER].try_into().unwrap();
        assert_eq!(record_length(&header), Ok(full.len()));
        assert!(record_length(b"GET /").is_err());
        assert!(record_length(&[22, 3, 1, 0x40, 0x01]).is_err());
        assert!(record_length(&[22, 3, 1, 0, 0]).is_err());
        assert!(record_length(&[23, 3, 3, 0, 1]).is_err());
    }

    /// Adds `more` to a length whose last byte is at `at`.
    fn lengthen(record: &mut [u8], at: usize, more: usize) {
        let sum = usize::from(record[at]) + more;
        record[at] = u8::try_from(sum).expect("a short hello");
    }

    /// After the message in its record, after the extensions in the message, after the list of names.
    #[test]
    fn a_hello_with_bytes_left_over_is_refused() {
        let hello = client_hello(Some("allowed.test"), false);
        let other = client_hello(Some("forbidden.test"), false);
        let more = &other[RECORD_HEADER..];
        let mut after_message = [&hello[..], more].concat();
        lengthen(&mut after_message, 4, more.len());
        let mut after_extensions = [&hello[..], &[9; 3]].concat();
        lengthen(&mut after_extensions, 4, 3);
        lengthen(&mut after_extensions, 8, 3);
        let mut names = server_names(&[(NAME_TYPE_HOST, "allowed.test")]);
        names.extend([9; 3]);
        lengthen(&mut names, 3, 3);
        for record in [after_message, after_extensions, with_extensions(names)] {
            let refused = check_client_hello(&record, "allowed.test");
            assert_eq!(refused, Err("bytes left over in a ClientHello"));
        }
    }
}
