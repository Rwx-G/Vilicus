//! How an instance gets its name (PRD FR-4, FR-65; D138, D177, D186; Story 8.3).
//!
//! # The steps
//!
//! The browser that has the setup says what the instance is to be called and where the certificate of that name comes
//! from ([`NameSetup::choose`]). That choice is stored and binds nobody: it can be changed, and the instance has no name
//! by it. The Gateway says what it has for the name ([`crate::gateway::Setup`]).
//!
//! The instance gets its name once that browser reached it so, with a certificate the browser takes
//! ([`NameSetup::confirm`]). What shows it is a mark: 32 random bytes that the Gateway tells under the chosen name alone,
//! to whoever asks there, and that the page brings back in its session. A mark is of one session and of the choice made
//! last, and is spent by the first try, whatever comes of it.
//!
//! From then on the name and every passkey hold each other, so the setup goes on under it and nowhere else.
//!
//! # The end of the setup page at the address
//!
//! As the name is stored, the temporary certificate is dropped, and the empty file [`SETUP_ENDED_FILE`] is made, without
//! which the socket unit of that page would be started again. Both are done again at each start from what `core.db` has.
//! When the file is there and `core.db` has no name, which is so of a `core.db` that was put back, the page stays closed
//! and the log says what opens it.
//!
//! # The way back
//!
//! Until the bootstrap ended, root can have the setup begin again at the address ([`NameSetup::restart`]): nothing is
//! bound to the name yet.
//!
//! # What the audit log has
//!
//! A choice that changes something, the name, and the new beginning, each with its entry in the transaction that stores
//! it. A step that is refused changes nothing and has none: whoever has no session of the setup can send as many as they
//! like.

use std::io;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use vilicus_proto::audit::AuditOutcome;
use vilicus_proto::client::{
    ApiError, ChosenName, NewName, ReachedName, SetupCode, SetupMark, SetupName, SetupState,
};
use vilicus_proto::gateway::NewSetupSession;
use vilicus_proto::one_time_token::OneTimeToken;
use vilicus_proto::session::SessionSecret;
use vilicus_proto::wire::{ByteString, Wire};
use vilicus_storage::SetupChoiceRow;
use vilicus_types::{ActionName, InstanceName, Tier};

use super::{Bootstrap, Hold, LOOK_AGAIN, NoToken, is_there, make_file};
use crate::audit::{Audited, Event, OwedEntry, Standing};
use crate::core_db::keep_entry;
use crate::gateway::Setup;
use crate::log;
use crate::passkeys::access::Access;

/// The command that has the setup begin again at the address of the host.
pub const RESTART_COMMAND: &str = "vilicus bootstrap restart";

/// The empty file of the data directory that says that the setup page at the address is over. The socket unit of that
/// page has it in a condition (`packaging/systemd/vilicus-gateway-setup.socket`).
pub const SETUP_ENDED_FILE: &str = "setup-ended";

/// The actions of the audit log.
const CHOOSE: ActionName = ActionName::from_static("bootstrap.name");
const NAME: ActionName = ActionName::from_static("instance.name");

/// The setup of an instance until it has its name, with all that it is made of. Each clone is the same one.
#[derive(Clone)]
pub(crate) struct NameSetup {
    pub(crate) bootstrap: Bootstrap,
    pub(crate) access: Access,
    pub(crate) setup: Arc<Setup>,
}

impl NameSetup {
    pub(crate) fn new(bootstrap: Bootstrap, access: Access, setup: Arc<Setup>) -> Self {
        // The Gateway may ask before core.db is open. What cannot be read opens nothing.
        if !matches!(
            is_there(&bootstrap.0.data.join(SETUP_ENDED_FILE)),
            Ok(false)
        ) {
            setup.certificate_installed();
        }
        Self {
            bootstrap,
            access,
            setup,
        }
    }

    /// Finds out how the setup stands, however long `core.db` takes to open.
    pub(crate) async fn begin(self) {
        self.bootstrap.clone().begin().await;
        while self.settle().await.is_err() {
            tokio::time::sleep(LOOK_AGAIN).await;
        }
    }

    /// Ends the setup page at the address when `core.db` says that it is over, and makes the file that says so if it is
    /// missing.
    pub(crate) async fn settle(&self) -> Result<(), ApiError> {
        let core_db = self.bootstrap.0.core_db.get();
        let core_db = core_db.ok_or(ApiError::StorageUnavailable)?;
        let data = self.bootstrap.0.data.clone();
        let is_over = core_db.bootstrap(move |tables| {
            let is_over = tables.instance_name()?.is_some() || tables.has_bootstrap_ended()?;
            keep_file(&data, is_over)?;
            Ok(is_over)
        });
        if is_over.await.map_err(|_| ApiError::StorageUnavailable)? {
            self.setup.certificate_installed();
        }
        Ok(())
    }

    /// How far the setup is for the browser that shows `secret`, or nothing. It is no use of its session.
    pub(crate) async fn state(
        &self,
        secret: Option<&SessionSecret>,
    ) -> Result<SetupState, ApiError> {
        if self.bootstrap.has_the_setup(secret)? {
            self.progress().await
        } else {
            Ok(SetupState::CodeNeeded)
        }
    }

    async fn progress(&self) -> Result<SetupState, ApiError> {
        if let Some(name) = self.access.instance_name().await? {
            let name = name.as_str().to_owned();
            return Ok(SetupState::Named(SetupName { name }));
        }
        let choice = self.choice().await?;
        Ok(choice.map_or(SetupState::NameNeeded, |choice| {
            SetupState::NameChosen(ChosenName {
                certificate: self.setup.finding(&choice.name),
                can_be_checked: self.setup.serves(&choice.name, choice.certificate_source),
                name: choice.name.as_str().to_owned(),
                certificate_source: choice.certificate_source,
            })
        }))
    }

    async fn choice(&self) -> Result<Option<SetupChoiceRow>, ApiError> {
        let core_db = self.bootstrap.0.core_db.get();
        let core_db = core_db.ok_or(ApiError::StorageUnavailable)?;
        let choice = core_db.bootstrap(|tables| tables.setup_choice()).await;
        choice.map_err(|_| ApiError::StorageUnavailable)
    }

    /// The name that was chosen and is not that of the instance yet.
    pub(crate) async fn chosen(&self) -> Option<InstanceName> {
        let is_open =
            self.bootstrap.is_pending() && matches!(self.access.instance_name().await, Ok(None));
        let choice = if is_open {
            self.choice().await
        } else {
            Ok(None)
        };
        choice.ok().flatten().map(|choice| choice.name)
    }

    /// Opens the setup for the browser that brings `code`, which is spent by it, and says how far the setup is.
    pub(crate) async fn open(&self, code: &SetupCode) -> Result<NewSetupSession, ApiError> {
        self.bootstrap
            .checked(OneTimeToken::from_text(&code.code).as_ref())?;
        // Before the code is spent.
        let state = self.progress().await?;
        let secret = self.bootstrap.open(code).await?;
        Ok(NewSetupSession { secret, state })
    }

    /// The setup for a step of the browser that shows `secret`.
    async fn held(&self, secret: &SessionSecret) -> Result<Hold, ApiError> {
        let hold = self.bootstrap.hold(secret).await?;
        hold.ok_or(ApiError::SetupSessionEnded)
    }

    /// Stores what the browser that shows `secret` says the instance is to be called.
    pub(crate) async fn choose(
        &self,
        secret: &SessionSecret,
        said: &NewName,
    ) -> Result<SetupState, ApiError> {
        let name = name_of(&said.name)?;
        let hold = self.held(secret).await?;
        let session = hold.session();
        let owed = self.entry(CHOOSE, said).await?;
        let (source, kept) = (said.certificate_source, owed.clone());
        let core_db = self.bootstrap.0.core_db.get();
        let core_db = core_db.ok_or(ApiError::StorageUnavailable)?;
        let stored = core_db.bootstrap(move |tables| {
            if !hold.stands() {
                return Ok(Err(ApiError::SetupSessionEnded));
            }
            let is_same =
                |choice: SetupChoiceRow| choice.name == name && choice.certificate_source == source;
            if tables.instance_name()?.is_some() || tables.setup_choice()?.is_some_and(is_same) {
                return Ok(Ok(false));
            }
            tables.set_setup_choice(&name, source)?;
            keep_entry(tables, &kept)?;
            Ok(Ok(true))
        });
        if stored.await.map_err(|_| ApiError::StorageUnavailable)?? {
            // What was told for another name shows nothing of this one.
            self.bootstrap.spend_mark(session);
            self.record(&owed).await;
        }
        self.bootstrap.prolong(session);
        self.progress().await
    }

    /// What the Gateway tells whoever reached it under `name`, while that is the chosen one.
    pub(crate) async fn mark(&self, name: &InstanceName) -> Result<SetupMark, ApiError> {
        // Before the name is read: a choice is stored first and draws another mark then, so one of a later choice is
        // told under no name before.
        let mark = self.bootstrap.mark().ok_or(ApiError::NotFound)?;
        let chosen = self.chosen().await;
        chosen
            .filter(|chosen| chosen == name)
            .ok_or(ApiError::NotFound)?;
        Ok(SetupMark {
            mark: ByteString(mark.to_vec()),
        })
    }

    /// Gives the instance its name, which the browser that shows `secret` reached it under.
    pub(crate) async fn confirm(
        &self,
        secret: &SessionSecret,
        reached: &ReachedName,
    ) -> Result<SetupState, ApiError> {
        let name = name_of(&reached.name)?;
        let hold = self.held(secret).await?;
        let session = hold.session();
        if let Some(named) = self.access.instance_name().await? {
            // The answer to the first of two did not arrive.
            return if named == name {
                self.progress().await
            } else {
                Err(ApiError::SetupNameNotReached)
            };
        }
        if !self.bootstrap.take_mark(session, &reached.mark.0) {
            return Err(ApiError::SetupNameNotReached);
        }
        let owed = self.entry(NAME, &name).await?;
        let (setup, kept) = (Arc::clone(&self.setup), owed.clone());
        let now = self.bootstrap.0.clocks.read().wall;
        let named = self.access.renamed(move |tables| {
            if !hold.stands() {
                return Ok(Err(ApiError::SetupSessionEnded));
            }
            let is_reached = |choice: SetupChoiceRow| {
                choice.name == name && setup.serves(&name, choice.certificate_source)
            };
            if !tables.setup_choice()?.is_some_and(is_reached) {
                return Ok(Err(ApiError::SetupNameNotReached));
            }
            tables.confirm_setup_choice(now)?;
            keep_entry(tables, &kept)?;
            Ok(Ok(()))
        });
        named.await??;
        self.setup.certificate_installed();
        self.bootstrap.prolong(session);
        if self.settle().await.is_err() {
            log::line(format_args!(
                "the instance has its name, and {SETUP_ENDED_FILE} is made at the next start"
            ));
        }
        self.record(&owed).await;
        self.progress().await
    }

    /// Has the setup begin again at the address, for root on this host: the instance forgets its name, and whoever has
    /// the setup loses it. `owed` is the entry of it.
    ///
    /// The page is there once its socket unit was started again, which the command says.
    pub(crate) async fn restart(&self, owed: OwedEntry) -> Result<(), NoToken> {
        let (bootstrap, data) = (self.bootstrap.clone(), self.bootstrap.0.data.clone());
        let restarted = self.access.renamed(move |tables| {
            if tables.has_bootstrap_ended()? {
                return Ok(Err(NoToken::Ended));
            }
            if let Err(refused) = bootstrap.take_back() {
                return Ok(Err(refused));
            }
            tables.forget_setup_choice()?;
            keep_entry(tables, &owed)?;
            match std::fs::remove_file(data.join(SETUP_ENDED_FILE)) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error.into()),
                _ => {}
            }
            Ok(Ok(()))
        });
        restarted.await.map_err(|_| NoToken::Unknown)??;
        self.setup.begin_again();
        log::line(format_args!(
            "root had the setup of this instance begin again: it has no name, and whoever had its setup lost it"
        ));
        Ok(())
    }

    /// The entry of a step with `parameters`, once the audit log has room for it.
    async fn entry(
        &self,
        action: ActionName,
        parameters: &impl Wire,
    ) -> Result<OwedEntry, ApiError> {
        let trail = &self.bootstrap.0.trail;
        let ready = trail.ready(Tier::HumanOnly, Standing::Ordinary);
        ready.await.map_err(|_| ApiError::NotRecorded)?;
        let audited =
            Audited::new(action, Tier::HumanOnly, parameters).map_err(|_| ApiError::NotRecorded)?;
        let step = Event::SetupStep {
            audited: &audited,
            outcome: AuditOutcome::Done,
        };
        trail.made(step).map_err(|_| ApiError::NotRecorded)
    }

    /// Has the audit log take the entry of a step that is done, which `core.db` keeps until it did.
    async fn record(&self, owed: &OwedEntry) {
        let trail = &self.bootstrap.0.trail;
        let is_recorded = trail.append(owed, Standing::Ordinary).await.is_ok()
            && match self.bootstrap.0.core_db.get() {
                Some(core_db) => core_db.entry_recorded(owed.entry().id).await.is_ok(),
                None => false,
            };
        if !is_recorded {
            trail.owes_core_entry();
        }
    }
}

/// The name `text` is, as a browser has it in an address.
fn name_of(text: &str) -> Result<InstanceName, ApiError> {
    let of_brackets = text
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'));
    let is_address = of_brackets.unwrap_or(text).parse::<IpAddr>().is_ok();
    InstanceName::new(text).ok_or(if is_address {
        ApiError::SetupNameIsAddress
    } else {
        ApiError::SetupNameRefused
    })
}

/// Has the file of `data` that says that the setup page at the address is over be there, when it `is_over`.
fn keep_file(data: &Path, is_over: bool) -> io::Result<()> {
    let file = data.join(SETUP_ENDED_FILE);
    match (is_over, is_there(&file)?) {
        (true, false) => {
            if let Err(error) = make_file(&file) {
                log::line(format_args!(
                    "{} could not be made, and is tried again at the next start: {error}",
                    file.display()
                ));
            }
        }
        (false, true) => log::line(format_args!(
            "{} says that the setup page at the address of this host is over, and core.db has no name of the \
             instance: nobody can set it up. Run `{RESTART_COMMAND}` as root to begin again",
            file.display()
        )),
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests;
