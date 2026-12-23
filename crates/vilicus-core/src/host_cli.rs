//! What the host's CLI (`vilicus <noun> <verb>`) takes of this crate, and all it takes (PRD FR-3; Story
//! 5.6): a way to ask its operator, a way to ask the running Core, and the messages in between.
//!
//! The CLI is a process of its own, run by root. It opens no file of the instance, holds no key and
//! derives none: what it is asked goes to the Core over the administration socket, a passphrase included,
//! and the Core decides (AD-8).

pub use vilicus_crypto::{KeyMemoryError, PromptError, SecretText, Terminal, harden_process};
pub use vilicus_proto::admin::{AdminReply, AdminRequest, ClockState, PendingDelay, Suspension};
pub use vilicus_types::{DeadlineKind, SuspensionCause, UtcMillis};

pub use crate::sockets::{AdminClient, AskError, ControlGroup, PeerUnit, UnitCgroups};
