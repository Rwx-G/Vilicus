//! The way of whoever serves a member's requests to the stage: a destination is tested there, and kept once its
//! reference was typed (D105, D188). The sockets listen before the stage runs, so this is there before it.

use std::pin::Pin;
use std::sync::{Arc, OnceLock};

use vilicus_storage::{AlertRecipient, CoreTables, PushDestinationRow, WipedText};
use vilicus_types::{Language, UtcMillis};

use super::receipt::NotConfirmed;
use super::{Stage, Transport};

/// A destination as a person gave it, before a test of it was seen.
pub struct NewDestination {
    /// Whose it is to be ([`Access::recipient`](crate::passkeys::access::Access::recipient)).
    pub recipient: AlertRecipient,
    /// Whether it is their second one, which is tried when the first fails.
    pub is_second: bool,
    /// The host name of the server. It is on the network of the household when it is named as a private destination.
    pub host: String,
    /// Its port.
    pub port: u16,
    /// The topic.
    pub topic: String,
    /// The access token, where the server asks for one.
    pub token: Option<WipedText>,
    /// The language of what is pushed there.
    pub language: Language,
}

impl From<NewDestination> for PushDestinationRow {
    fn from(new: NewDestination) -> Self {
        Self {
            recipient: new.recipient,
            is_second: new.is_second,
            host: new.host,
            port: new.port,
            topic: new.topic,
            token: new.token,
            language: new.language,
            // `core.db` has the time it is stored at.
            confirmed_at: UtcMillis::UNIX_EPOCH,
            failing_since: None,
        }
    }
}

type Confirmed = Result<PushDestinationRow, NotConfirmed>;

/// One that is stored, to be tested once more.
impl From<PushDestinationRow> for NewDestination {
    fn from(stored: PushDestinationRow) -> Self {
        Self {
            recipient: stored.recipient,
            is_second: stored.is_second,
            host: stored.host,
            port: stored.port,
            topic: stored.topic,
            token: stored.token,
            language: stored.language,
        }
    }
}

/// What is stored with a destination, or not at all.
pub(crate) type Along =
    Box<dyn FnOnce(&CoreTables<'_>) -> vilicus_storage::Result<()> + Send + 'static>;

type Ended<'a> = Pin<Box<dyn Future<Output = Result<(), NotConfirmed>> + Send + 'a>>;

/// A [`Stage`], whatever its pushes go by.
trait Tested: Send + Sync {
    fn test(&self, destination: PushDestinationRow) -> Ended<'_>;

    fn confirm<'a>(
        &'a self,
        recipient: AlertRecipient,
        is_second: bool,
        typed: &'a str,
        along: Along,
    ) -> Ended<'a>;

    fn confirm_unstored(
        &self,
        recipient: AlertRecipient,
        is_second: bool,
        typed: &str,
    ) -> Confirmed;
}

impl<T: Transport> Tested for Stage<T> {
    fn test(&self, destination: PushDestinationRow) -> Ended<'_> {
        Box::pin(self.test(destination))
    }

    fn confirm<'a>(
        &'a self,
        recipient: AlertRecipient,
        is_second: bool,
        typed: &'a str,
        along: Along,
    ) -> Ended<'a> {
        Box::pin(self.confirm_with(recipient, is_second, typed, along))
    }

    fn confirm_unstored(
        &self,
        recipient: AlertRecipient,
        is_second: bool,
        typed: &str,
    ) -> Confirmed {
        self.confirm_unstored(recipient, is_second, typed)
    }
}

/// The destinations of this Core. Each clone is the same one.
///
/// It asks nobody who they are: whoever calls it has let a member in, and has had them confirm a change with a
/// step-up.
#[derive(Clone, Default)]
pub struct Destinations(Arc<OnceLock<Arc<dyn Tested>>>);

impl Destinations {
    /// They are those of `stage` from now on. The first stage counts.
    pub(crate) fn are_of<T: Transport>(&self, stage: &Arc<Stage<T>>) {
        let stage: Arc<dyn Tested> = Arc::<Stage<T>>::clone(stage);
        // There is one stage per process.
        let _ = self.0.set(stage);
    }

    /// Sends a test to `new`, which takes no place yet. A server can take 30 seconds to answer.
    ///
    /// # Errors
    ///
    /// [`NotConfirmed::NotSent`] also while the Core starts.
    pub async fn test(&self, new: NewDestination) -> Result<(), NotConfirmed> {
        let stage = self.0.get().ok_or(NotConfirmed::NotSent)?;
        stage.test(new.into()).await
    }

    /// Keeps the destination whose test had the reference that `recipient` typed, in place of the one they had there.
    ///
    /// # Errors
    ///
    /// [`NotConfirmed::NoTest`] also after a restart of the Core: the test is begun anew.
    pub async fn confirm(
        &self,
        recipient: AlertRecipient,
        is_second: bool,
        typed: &str,
    ) -> Result<(), NotConfirmed> {
        let alone: Along = Box::new(|_| Ok(()));
        self.confirm_with(recipient, is_second, typed, alone).await
    }

    /// The same, with `along` in the transaction that stores it: both, or neither.
    pub(crate) async fn confirm_with(
        &self,
        recipient: AlertRecipient,
        is_second: bool,
        typed: &str,
        along: Along,
    ) -> Result<(), NotConfirmed> {
        let stage = self.0.get().ok_or(NotConfirmed::NoTest)?;
        stage.confirm(recipient, is_second, typed, along).await
    }

    /// The destination whose test had the reference that `recipient` typed, and ends that test. Nothing is stored of
    /// it: `recipient` is about to be, and the caller stores both in one transaction, or neither. It looks there
    /// whether the server is private still ([`check`](super::check)), and sets when it was confirmed.
    ///
    /// # Errors
    ///
    /// [`NotConfirmed::NoTest`] also after a restart of the Core: the test is begun anew.
    pub(crate) fn confirm_unstored(
        &self,
        recipient: AlertRecipient,
        is_second: bool,
        typed: &str,
    ) -> Confirmed {
        let stage = self.0.get().ok_or(NotConfirmed::NoTest)?;
        stage.confirm_unstored(recipient, is_second, typed)
    }
}
