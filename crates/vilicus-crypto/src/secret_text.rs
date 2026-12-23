//! A secret on its way from a person to the Core (spine AD-8, PRD FR-3; Story 5.6): typed at a prompt of
//! the host's CLI, sent over the administration socket, received by the Core. It has one buffer at each
//! end, locked and guarded as key memory is, and wiped as it is dropped ([`WorkingMemory`]).
//!
//! It is no key: whoever holds one must still have the Core verify it. It needs no key pool, which the CLI
//! does not have.

use vilicus_types::PASSPHRASE_MAX_LEN;

use crate::error::{CryptoError, KeyMemoryError};
use crate::memory::WorkingMemory;

/// A secret text. Not `Clone`, `Copy`, `Debug` or `Display`: its bytes are lent, never copied out.
///
/// ```
/// use vilicus_crypto::SecretText;
///
/// let mut incoming = SecretText::incoming(5)?;
/// incoming.space().copy_from_slice(b"typed");
/// incoming.advance(5);
/// assert_eq!(incoming.finish().unwrap().as_ref(), "typed");
/// # Ok::<(), vilicus_crypto::CryptoError>(())
/// ```
///
/// ```compile_fail
/// fn shown(secret: vilicus_crypto::SecretText) {
///     println!("{secret:?}");
/// }
/// ```
pub struct SecretText {
    memory: WorkingMemory,
    len: usize,
}

impl SecretText {
    /// The most bytes of a secret: more than those of any passphrase the Core accepts, whose limit
    /// counts them once normalised (D128), so that the Core is the one that refuses it.
    pub const MAX_LEN: usize = 3 * PASSPHRASE_MAX_LEN;

    /// The buffer of a secret of `len` bytes, of which nothing came yet. Refused above
    /// [`MAX_LEN`](Self::MAX_LEN), and when the memory cannot be locked.
    pub fn incoming(len: usize) -> Result<IncomingSecret, CryptoError> {
        if len > Self::MAX_LEN {
            return Err(CryptoError::SecretTooLong);
        }
        Ok(IncomingSecret::with_room(len)?)
    }
}

impl AsRef<str> for SecretText {
    fn as_ref(&self) -> &str {
        str::from_utf8(&self.memory.passphrase()[..self.len]).expect("checked as it was finished")
    }
}

/// A secret as it arrives, whatever it is read from.
pub struct IncomingSecret(SecretText);

impl IncomingSecret {
    /// The buffer of `len` bytes that may be more than a secret: a typed line and its end.
    pub(crate) fn with_room(len: usize) -> Result<Self, KeyMemoryError> {
        Ok(Self(SecretText {
            // One byte more: a secret of no byte has a buffer too.
            memory: WorkingMemory::new(0, len + 1)?,
            len: 0,
        }))
    }

    /// Where its next bytes go: empty once it is whole.
    pub fn space(&mut self) -> &mut [u8] {
        let received = self.0.len;
        let (_, buffer) = self.0.memory.split();
        let whole = buffer.len() - 1;
        &mut buffer[received..whole]
    }

    /// Says that `count` bytes were written at the start of [`space`](Self::space).
    pub fn advance(&mut self, count: usize) {
        self.0.len += count.min(self.space().len());
    }

    /// The bytes that came.
    fn received(&self) -> &[u8] {
        &self.0.memory.passphrase()[..self.0.len]
    }

    /// Whether the end of a line came last, which is then dropped: it is no part of the secret.
    pub(crate) fn take_line_end(&mut self) -> bool {
        let is_line = self.received().ends_with(b"\n");
        self.0.len -= usize::from(is_line);
        is_line
    }

    /// The secret, of the bytes that came; `None`, and they are wiped, when they are not UTF-8.
    pub fn finish(self) -> Option<SecretText> {
        str::from_utf8(self.received()).is_ok().then_some(self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::working_memory_wiped;

    fn secret(bytes: &[u8]) -> Option<SecretText> {
        let mut incoming = SecretText::incoming(bytes.len()).expect("a buffer");
        for byte in bytes {
            incoming.space()[0] = *byte;
            incoming.advance(1);
        }
        assert!(incoming.space().is_empty());
        incoming.advance(1);
        assert_eq!(incoming.received(), bytes);
        incoming.finish()
    }

    #[test]
    fn a_secret_is_the_text_that_came() {
        for text in [
            "",
            "a",
            "correct horse \u{e9}",
            &"x".repeat(SecretText::MAX_LEN),
        ] {
            assert_eq!(secret(text.as_bytes()).expect("text").as_ref(), text);
        }
    }

    #[test]
    fn a_secret_too_long_has_no_buffer() {
        let refused = SecretText::incoming(SecretText::MAX_LEN + 1).err();
        assert_eq!(refused, Some(CryptoError::SecretTooLong));
    }

    /// Whether it is finished, refused, or given up while it arrives.
    #[test]
    fn a_secret_is_wiped_as_it_is_dropped() {
        working_memory_wiped::take();
        drop(secret(b"typed"));
        assert!(secret(b"\xff\xfe").is_none());
        let mut incoming = SecretText::incoming(9).expect("a buffer");
        incoming.space()[..5].copy_from_slice(b"typed");
        incoming.advance(5);
        drop(incoming);
        let wiped = working_memory_wiped::take();
        assert_eq!(wiped.len(), 3);
        assert!(wiped.iter().all(|(_, _, all_zero)| *all_zero));
    }
}
