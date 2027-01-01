//! The MAC that the number of a further browser is made of (Story 9.7; D206): HMAC-SHA-256 under a pairing code.
//!
//! The code is no key. It is a few digits that a person types, good for one pairing of a few minutes, and the browser sends
//! only a part of it. Whoever does not have the rest has one chance in as many as there are of it, since the Core takes one
//! try. What is computed here keeps nothing secret, and gives no key.

use vilicus_types::SHA256_LEN;

use crate::KEY_LEN;
use crate::aws_lc;

/// The HMAC-SHA-256 of `message` under the digits `code`.
///
/// ```
/// let mac = vilicus_crypto::pairing_mac(b"01234567890", b"a message");
/// assert_ne!(mac, vilicus_crypto::pairing_mac(b"01234567891", b"a message"));
/// ```
pub fn pairing_mac<const N: usize>(code: &[u8; N], message: &[u8]) -> [u8; SHA256_LEN] {
    const { assert!(N <= KEY_LEN) };
    // HMAC itself fills a key that is shorter than its block with zeros (RFC 2104), so these change nothing.
    let mut key = [0; KEY_LEN];
    key[..N].copy_from_slice(code);
    aws_lc::hmac_sha256(&key, &[message])
}

#[cfg(test)]
mod tests {
    use vilicus_types::sha256_hex;

    use super::*;

    /// RFC 4231, test case 2, whose key has 4 bytes.
    #[test]
    fn a_short_key_is_that_of_the_rfc() {
        assert_eq!(
            pairing_mac(b"Jefe", b"what do ya want for nothing?"),
            sha256_hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
        );
    }
}
