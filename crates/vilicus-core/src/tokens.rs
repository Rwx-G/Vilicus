//! The capability tokens: what lets an AI process or a plugin act for a member, for one task and a short time
//! (AD-11, D113, D210; Story 10.2).
//!
//! A token is a number drawn at random. What it is good for is a [`Scope`] that the Core alone has, in memory: a Core
//! that is started again knows none. The Core issues one over a verified connection ([`Held::issue`]) and keeps a hash
//! of it, and the peer sends it with each request.
//!
//! [`Tokens::admit`] is the one place that decides whether a request goes on: it looks for the token, holds it to the
//! instance and the connection it was issued to, to its end on the monotonic clock and to its budget, and takes a call
//! from that budget, all under one lock. Revocation takes the token away under the same lock, so nothing comes between
//! the look and the use. What it gives is a [`Caller`], which nothing else makes, and no tool is asked without one.
//!
//! A token ends with its connection, which ends with the process the Core verified (D125), and with those of its member
//! ([`Tokens::revoke_all_of`]). A call that waits when its token is revoked is dropped where it waits; what it had
//! begun to write goes on to its audit entry, as for a peer that leaves.
//!
//! No tool issues or revokes a token (I18): a module does not depend on this crate, and a [`Caller`] leads to neither.
//!
//! ```compile_fail,E0599
//! fn of_a_tool(caller: &vilicus_core::tokens::Caller) {
//!     caller.issue();
//! }
//! ```
//!
//! ```compile_fail,E0624
//! let tokens = vilicus_core::tokens::Tokens::new(todo!(), todo!());
//! ```

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use tokio::sync::mpsc;
use vilicus_crypto::{os_random, sha256};
use vilicus_proto::capability_token::{CAPABILITY_TOKEN_LEN, CapabilityToken};
use vilicus_types::{
    ActionName, CAPABILITY_TOKEN_DEFAULT_BUDGET, CAPABILITY_TOKEN_LIFETIME, ClientError,
    ClientFacingError, ErrorCode, Id, MessageKey, ModuleName, RetryClass, SHA256_LEN,
};

use crate::audit::{RefusedCall, Trail};
use crate::clock::Clocks;
use crate::instances::{AiProcess, AiRole, Instance, Provider};
use crate::log;
use crate::passkeys::access::{ENTRIES_AT_ONCE, ENTRY_EVERY, Entries, Entry};
use crate::sockets::race::{First, first};
use crate::sockets::{Connection, PeerUnit, Stop};

/// The domain of the hash that stands for a token (D124).
const HANDLE_DOMAIN: &[u8] = b"vilicus/v1/capability-token-handle";

/// Tokens that wait to be sent to one peer. `[ASSUMPTION]`: a peer that reads has none that waits.
const TO_GIVE: usize = 8;

/// A partition a token reaches, by whose it is to the member of the token: no value names that of another member.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    /// The member's own.
    Own,
    /// That of the household.
    Household,
}

/// What a token is asked for: a task of one member, and the least it needs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    /// The task.
    pub task: Id,
    /// For whom.
    pub member: Id,
    /// The modules it reaches.
    pub modules: Vec<ModuleName>,
    /// The partitions it reaches.
    pub partitions: Vec<Reach>,
    /// The actions it may do.
    pub actions: Vec<ActionName>,
}

/// What a token is good for. Its end and its budget are not here: they are [`Tokens::admit`]'s to know.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scope {
    grant: Grant,
    provider: Option<Provider>,
}

impl Scope {
    /// The task.
    pub fn task(&self) -> Id {
        self.grant.task
    }

    /// The member it acts for.
    pub fn member(&self) -> Id {
        self.grant.member
    }

    /// The modules.
    pub fn modules(&self) -> &[ModuleName] {
        &self.grant.modules
    }

    /// The partitions.
    pub fn partitions(&self) -> &[Reach] {
        &self.grant.partitions
    }

    /// The actions.
    pub fn actions(&self) -> &[ActionName] {
        &self.grant.actions
    }

    /// The provider whose model asks; `None` for a plugin.
    pub fn provider(&self) -> Option<&Provider> {
        self.provider.as_ref()
    }
}

/// Who calls a tool, as the Core knows it: the instance it started, and the token it issued to it. Only a request that
/// was admitted has one.
#[derive(Clone, Debug)]
pub struct Caller {
    instance: Arc<Instance>,
    scope: Arc<Scope>,
    token: Id,
}

impl Caller {
    /// The role, the member and the provider of the AI process; `None` for a plugin.
    pub fn process(&self) -> Option<&AiProcess> {
        self.instance.process()
    }

    /// The instance.
    pub fn instance(&self) -> &Instance {
        &self.instance
    }

    /// What its token is good for.
    pub fn scope(&self) -> &Scope {
        &self.scope
    }

    /// What the audit log calls the token. It is not the token.
    pub fn token(&self) -> Id {
        self.token
    }

    /// Whether it may have a tool at all.
    pub(crate) fn may_have_tools(&self) -> bool {
        may_have_tools(&self.instance)
    }
}

/// Whether an instance may have a tool, by what it does (`doc/ai-safety.md` section 2): the reader gives a typed answer
/// and asks nothing. The drafter reads what it answers to, and the researcher asks for pages. Which tools an instance
/// has is for its token to say.
fn may_have_tools(instance: &Instance) -> bool {
    match instance.process().map(|process| process.role) {
        Some(AiRole::Reader) => false,
        Some(AiRole::Planner | AiRole::Drafter | AiRole::Researcher { .. }) | None => true,
    }
}

/// Why no token was issued. Nothing was sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum NotIssued {
    /// The member is suspended.
    Suspended,
    /// `core.db` did not say yet who is suspended: it is not open, or nobody read it since the Core started.
    NotKnown,
    /// The AI process is that of another member.
    OtherMember,
    /// The researcher is that of another task.
    OtherTask,
    /// Actions for an instance that may have no tool.
    NoTools,
    /// The connection ended.
    Ended,
    /// The peer does not read those it was given.
    Unread,
    /// The system gave no random number.
    NoRandom,
}

impl fmt::Display for NotIssued {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Suspended => "its member is suspended",
            Self::NotKnown => "nobody knows yet who is suspended",
            Self::OtherMember => "the AI process acts for another member",
            Self::OtherTask => "the researcher has another task",
            Self::NoTools => "the instance may have no tool",
            Self::Ended => "its connection ended",
            Self::Unread => "the peer does not read its tokens",
            Self::NoRandom => "no random number",
        })
    }
}

impl std::error::Error for NotIssued {}

/// Why a request is refused before any tool sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TokenRefused {
    /// It has none.
    Missing,
    /// The Core knows no such token: it was never issued, or was revoked, or its connection ended.
    Unknown,
    /// It was issued to another instance.
    OtherPeer,
    /// It was issued to the same instance, over another connection.
    OtherConnection,
    /// Its time is over.
    Expired,
    /// Its calls are spent.
    Spent,
    /// The instance may have no tool.
    NoTools,
    /// It was revoked while the call waited.
    Revoked,
    /// The request breaks the protocol, so nobody looked for its token.
    Malformed,
}

impl TokenRefused {
    /// What the audit log says.
    pub(crate) const fn audited(self) -> &'static str {
        match self {
            Self::Missing => "token.missing",
            Self::Unknown => "token.unknown",
            Self::OtherPeer => "token.other_peer",
            Self::OtherConnection => "token.other_connection",
            Self::Expired => "token.expired",
            Self::Spent => "token.spent",
            Self::NoTools => "token.no_tools",
            Self::Revoked => "token.revoked",
            Self::Malformed => "request.malformed",
        }
    }
}

/// What the peer is told. That a token is good for somebody else is not.
impl ClientFacingError for TokenRefused {
    fn code(&self) -> ErrorCode {
        ErrorCode::from_static(match self {
            Self::OtherPeer | Self::OtherConnection => Self::Unknown.audited(),
            told => told.audited(),
        })
    }

    fn message_key(&self) -> MessageKey {
        MessageKey::from_static(match self {
            Self::Missing => "error.token.missing",
            Self::Unknown | Self::OtherPeer | Self::OtherConnection => "error.token.unknown",
            Self::Expired => "error.token.expired",
            Self::Spent => "error.token.spent",
            Self::NoTools => "error.token.no_tools",
            Self::Revoked => "error.token.revoked",
            Self::Malformed => "error.request.malformed",
        })
    }

    fn retry_class(&self) -> RetryClass {
        match self {
            // What it had begun may be done.
            Self::Revoked => RetryClass::UnknownOutcome,
            _ => RetryClass::NotRetryable,
        }
    }
}

/// What a request asks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ask {
    /// What the Core speaks, or its tools. It takes nothing from the budget.
    List,
    /// To run a tool.
    Call,
    /// Something that breaks the protocol.
    Malformed,
}

/// A request that goes on.
#[derive(Debug)]
pub(crate) struct Admission {
    pub(crate) caller: Caller,
    revoked: Stop,
}

impl Admission {
    /// What `call` gives, unless the token is revoked first: the call is then dropped where it waits.
    pub(crate) async fn hold<F: Future>(&self, call: F) -> Result<F::Output, ClientError> {
        match first(self.revoked.begun(), call).await {
            First::A(()) => Err(TokenRefused::Revoked.to_client_error()),
            First::B(given) => Ok(given),
        }
    }
}

/// What stands for a token in the memory of the Core.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct Handle([u8; SHA256_LEN]);

impl Handle {
    fn of(token: &CapabilityToken) -> Self {
        Self(sha256(&[HANDLE_DOMAIN, token.as_bytes()].concat()))
    }
}

/// A token that was issued and not revoked.
struct Issued {
    id: Id,
    instance: Arc<Instance>,
    scope: Arc<Scope>,
    /// Compared by its place, which nothing else has while this is here.
    connection: Weak<Connection>,
    /// On the monotonic clock.
    ends: Duration,
    /// Calls that are left.
    left: u32,
    revoked: Stop,
}

#[derive(Default)]
struct Table {
    issued: HashMap<Handle, Issued>,
    /// The members who get none. Nobody gets one before `core.db` said who they are.
    suspended: Option<HashSet<Id>>,
    /// The entries that the refusals of each instance may still have, and when it last was refused.
    refusals: HashMap<PeerUnit, (Entries, Duration)>,
}

impl Table {
    /// Takes away the tokens that `is_revoked` names, and says how many.
    fn revoke(&mut self, is_revoked: impl Fn(&Issued) -> bool) -> usize {
        let before = self.issued.len();
        self.issued.retain(|_, issued| {
            let goes = is_revoked(issued);
            if goes {
                issued.revoked.begin();
            }
            !goes
        });
        before - self.issued.len()
    }

    /// Decides on `token`, and takes a call from its budget for one that is let through.
    fn admit(
        &mut self,
        instance: &Arc<Instance>,
        connection: &Arc<Connection>,
        token: Option<&CapabilityToken>,
        ask: Ask,
        now: Duration,
    ) -> Result<Admission, (TokenRefused, Option<Caller>)> {
        let token = token.ok_or((TokenRefused::Missing, None))?;
        let issued = self.issued.get_mut(&Handle::of(token));
        let issued = issued.ok_or((TokenRefused::Unknown, None))?;
        let caller = Caller {
            instance: Arc::clone(&issued.instance),
            scope: Arc::clone(&issued.scope),
            token: issued.id,
        };
        let why = if issued.instance != *instance {
            TokenRefused::OtherPeer
        } else if !std::ptr::eq(issued.connection.as_ptr(), Arc::as_ptr(connection)) {
            TokenRefused::OtherConnection
        } else if now >= issued.ends {
            TokenRefused::Expired
        } else if ask == Ask::Call && !caller.may_have_tools() {
            TokenRefused::NoTools
        } else if ask == Ask::Call && issued.left == 0 {
            TokenRefused::Spent
        } else {
            if ask == Ask::Call {
                issued.left -= 1;
            }
            return Ok(Admission {
                caller,
                revoked: issued.revoked.clone(),
            });
        };
        Err((why, Some(caller)))
    }

    /// Whether a refusal of `unit` at `now` has an entry.
    fn entry(&mut self, unit: &PeerUnit, now: Duration) -> Entry {
        // By then one has all its entries again: it is as one that was never refused.
        let whole = ENTRY_EVERY * (ENTRIES_AT_ONCE + 1);
        self.refusals
            .retain(|_, (_, last)| now.saturating_sub(*last) < whole);
        let (entries, last) = self
            .refusals
            .entry(unit.clone())
            .or_insert_with(|| (Entries::new(now), now));
        *last = now;
        entries.next(now)
    }
}

struct Shared {
    clocks: Arc<dyn Clocks>,
    trail: Trail,
    table: Mutex<Table>,
}

/// The capability tokens of this Core. Each clone is the same.
#[derive(Clone)]
pub struct Tokens(Arc<Shared>);

impl Tokens {
    /// None, with the entries of what is refused in `trail`.
    pub(crate) fn new(clocks: Arc<dyn Clocks>, trail: Trail) -> Self {
        Self(Arc::new(Shared {
            clocks,
            trail,
            table: Mutex::default(),
        }))
    }

    fn table(&self) -> MutexGuard<'_, Table> {
        self.0.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn now(&self) -> Duration {
        self.0.clocks.read().monotonic
    }

    /// Lets the Core issue tokens to `instance` over `connection`, which was just verified, and revokes them all as it
    /// ends. The receiver has what is to be sent there.
    pub(crate) fn hold(
        &self,
        instance: &Arc<Instance>,
        connection: &Arc<Connection>,
    ) -> (Held, mpsc::Receiver<CapabilityToken>) {
        let (outbox, to_give) = mpsc::channel(TO_GIVE);
        let ending = Arc::downgrade(connection);
        let tokens = self.clone();
        connection.bind(move || {
            let of_it = |issued: &Issued| Weak::ptr_eq(&issued.connection, &ending);
            tokens.table().revoke(of_it);
        });
        let held = Held {
            tokens: self.clone(),
            instance: Arc::clone(instance),
            connection: Arc::downgrade(connection),
            outbox,
        };
        (held, to_give)
    }

    /// Decides on a request that `instance` made over `connection` with `token`. One that is refused is in the audit
    /// log when this returns, or is on its way there, unless too many were before it.
    pub(crate) async fn admit(
        &self,
        instance: &Arc<Instance>,
        connection: &Arc<Connection>,
        token: Option<&CapabilityToken>,
        ask: Ask,
    ) -> Result<Admission, TokenRefused> {
        let (why, of) = {
            let mut table = self.table();
            // Under the lock, so that no request is let through on a time from before it waited.
            let now = self.now();
            match table.admit(instance, connection, token, ask, now) {
                Ok(admission) => return Ok(admission),
                Err(refused) => refused,
            }
        };
        self.record(instance, of, ask, why).await;
        Err(why)
    }

    /// Records that a request of `instance` broke the protocol, as one that [`admit`](Self::admit) refuses. What the
    /// peer is told is for its protocol to say.
    pub(crate) async fn malformed(&self, instance: &Arc<Instance>) {
        self.record(instance, None, Ask::Malformed, TokenRefused::Malformed)
            .await;
    }

    async fn record(
        &self,
        instance: &Arc<Instance>,
        of: Option<Caller>,
        ask: Ask,
        why: TokenRefused,
    ) {
        let unit = instance.unit();
        let entry = {
            let mut table = self.table();
            let now = self.now();
            table.entry(unit, now)
        };
        match entry {
            Entry::Recorded { without } => {
                if without > 0 {
                    log::line(format_args!(
                        "peer/{unit}: {without} refused requests have no entry in the audit log: \
                         there were too many"
                    ));
                }
                self.0
                    .trail
                    .token_refused(RefusedCall {
                        by: Arc::clone(instance),
                        token: of,
                        ask,
                        why,
                    })
                    .await;
            }
            Entry::FirstWithout => log::line(format_args!(
                "peer/{unit}: too many requests are refused for each to have its entry in the audit log"
            )),
            Entry::Without => {}
        }
    }

    /// Revokes the token the audit log calls `id`. False when there is none.
    pub fn revoke(&self, id: Id) -> bool {
        self.table().revoke(|issued| issued.id == id) > 0
    }

    /// Revokes every token that acts for `member`, and says how many. It bars none that comes after
    /// ([`suspend`](Self::suspend)).
    pub fn revoke_all_of(&self, member: Id) -> usize {
        self.table()
            .revoke(|issued| issued.scope.member() == member)
    }

    /// Says who is suspended, as `core.db` has it. Before the first time no token is issued at all, so an instance that is
    /// started early acts for nobody whose suspension this Core has not read yet.
    pub(crate) fn suspended_are(&self, members: impl IntoIterator<Item = Id>) {
        self.table().suspended = Some(members.into_iter().collect());
    }

    /// Whether tokens can be issued.
    #[cfg(feature = "testing")]
    pub(crate) fn knows_who_is_suspended(&self) -> bool {
        self.table().suspended.is_some()
    }

    /// Revokes every token that acts for `member`, and issues none until [`resume`](Self::resume). `core.db` keeps the
    /// suspension, and another Core reads it there ([`suspended_are`](Self::suspended_are)).
    pub fn suspend(&self, member: Id) -> usize {
        let mut table = self.table();
        if let Some(suspended) = &mut table.suspended {
            suspended.insert(member);
        }
        table.revoke(|issued| issued.scope.member() == member)
    }

    /// Lets tokens be issued for `member` again.
    pub fn resume(&self, member: Id) {
        if let Some(suspended) = &mut self.table().suspended {
            suspended.remove(&member);
        }
    }
}

/// A verified connection of an instance, over which the Core issues tokens to it.
#[derive(Clone)]
pub struct Held {
    tokens: Tokens,
    instance: Arc<Instance>,
    connection: Weak<Connection>,
    outbox: mpsc::Sender<CapabilityToken>,
}

impl Held {
    /// Who is at the other end.
    pub fn instance(&self) -> &Instance {
        &self.instance
    }

    /// Issues a token for `grant` and has it sent to the peer. Gives what the audit log calls it, by which it is
    /// [revoked](Tokens::revoke): nothing else in the Core has the token itself.
    pub fn issue(&self, grant: Grant) -> Result<Id, NotIssued> {
        let process = self.instance.process();
        if let Some(process) = process {
            if process.member != grant.member {
                return Err(NotIssued::OtherMember);
            }
            if matches!(process.role, AiRole::Researcher { task } if task != grant.task) {
                return Err(NotIssued::OtherTask);
            }
        }
        if !may_have_tools(&self.instance) && !grant.actions.is_empty() {
            return Err(NotIssued::NoTools);
        }
        let provider = process.map(|process| process.provider.clone());
        let (mut secret, mut random) = ([0; CAPABILITY_TOKEN_LEN], [0; 10]);
        os_random(&mut secret).map_err(|_| NotIssued::NoRandom)?;
        os_random(&mut random).map_err(|_| NotIssued::NoRandom)?;
        let token = CapabilityToken::from_bytes(secret);

        let connection = self.connection.upgrade().ok_or(NotIssued::Ended)?;
        let mut table = self.tokens.table();
        let reading = self.tokens.0.clocks.read();
        let id = Id::new_v7(reading.wall, random).map_err(|_| NotIssued::NoRandom)?;
        match &table.suspended {
            None => return Err(NotIssued::NotKnown),
            Some(suspended) if suspended.contains(&grant.member) => {
                return Err(NotIssued::Suspended);
            }
            Some(_) => {}
        }
        // One that ends from now on revokes what is in the table, once this lock is free.
        if connection.has_ended() {
            return Err(NotIssued::Ended);
        }
        let to_give = self.outbox.try_reserve().map_err(|error| match error {
            mpsc::error::TrySendError::Full(()) => NotIssued::Unread,
            mpsc::error::TrySendError::Closed(()) => NotIssued::Ended,
        })?;
        // One that is over is told apart from an unknown one for as long again.
        let now = reading.monotonic;
        table
            .issued
            .retain(|_, issued| now < issued.ends + CAPABILITY_TOKEN_LIFETIME);
        let issued = Issued {
            id,
            instance: Arc::clone(&self.instance),
            scope: Arc::new(Scope { grant, provider }),
            connection: self.connection.clone(),
            ends: now + CAPABILITY_TOKEN_LIFETIME,
            left: CAPABILITY_TOKEN_DEFAULT_BUDGET,
            revoked: Stop::default(),
        };
        table.issued.insert(Handle::of(&token), issued);
        to_give.send(token);
        Ok(id)
    }
}

#[cfg(test)]
pub(crate) mod tests;
