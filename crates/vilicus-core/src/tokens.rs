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
//! The kill switch ([`Tokens::stop_all`], Story 10.9) bars new ones and takes all away under the same lock. Until it is
//! [lifted](Tokens::lift) nobody gets one, and no task from before goes on after ([`Tokens::goes_on`]).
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

use tokio::sync::{mpsc, watch};
use vilicus_crypto::{os_random, sha256};
use vilicus_proto::capability_token::{CAPABILITY_TOKEN_LEN, CapabilityToken};
use vilicus_proto::plugin_state::StateReply;
use vilicus_types::{
    ActionName, CAPABILITY_TOKEN_DEFAULT_BUDGET, CAPABILITY_TOKEN_LIFETIME, ClientError,
    ClientFacingError, EffectiveTaint, ErrorCode, Id, MessageKey, ModuleName, RetryClass,
    SHA256_LEN, Taint,
};

use crate::audit::{RefusedCall, Trail};
use crate::clock::Clocks;
use crate::instances::{AiProcess, AiRole, Instance, Provider};
use crate::log;
use crate::passkeys::access::{ENTRIES_AT_ONCE, ENTRY_EVERY, Entries, Entry};
use crate::plugin_state::StateRefused;
use crate::record::Consumed;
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

impl Reach {
    /// Every one there is: a new one has to be given its place here.
    pub(crate) fn all() -> impl Iterator<Item = Self> {
        std::iter::successors(Some(Self::Own), |reach| match reach {
            Self::Own => Some(Self::Household),
            Self::Household => None,
        })
    }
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

/// What a task or a process was given so far. It only ever grows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HasRead {
    /// Whether anything of it taints an AI session, whoever it is for (D70).
    pub(crate) taint: Taint,
    /// The data types of all of it, and its most restrictive taint as the member saw it.
    pub(crate) consumed: Consumed,
    /// The authors of the `trusted` records in it. A record of theirs is that of another member for everybody else, and a
    /// process may serve several.
    pub(crate) written_by: Vec<Id>,
    /// Those of them whose free text is in it.
    pub(crate) texts_by: Vec<Id>,
    /// The members whose own partition any of it is from.
    pub(crate) own_of: Vec<Id>,
    /// Whether free text from the own partition of a member is in it, whoever wrote that (D104).
    pub(crate) has_personal_text: bool,
}

impl HasRead {
    /// Of one that was given nothing.
    pub(crate) const NOTHING: Self = Self {
        taint: Taint::Trusted,
        consumed: Consumed::NOTHING,
        written_by: Vec::new(),
        texts_by: Vec::new(),
        own_of: Vec::new(),
        has_personal_text: false,
    };

    pub(crate) fn join(&mut self, other: &Self) {
        if other.taint == Taint::External {
            self.taint = Taint::External;
        }
        self.consumed.join(&other.consumed);
        join_each(&mut self.written_by, &other.written_by);
        join_each(&mut self.texts_by, &other.texts_by);
        join_each(&mut self.own_of, &other.own_of);
        self.has_personal_text |= other.has_personal_text;
    }

    /// The same as a task for `member` has it: what another member wrote taints it as if it had read that itself.
    fn seen_by(mut self, member: Id) -> Self {
        let is_of_another = |authors: &[Id]| authors.iter().any(|author| *author != member);
        if is_of_another(&self.written_by) {
            self.consumed.taint = self.consumed.taint.max(EffectiveTaint::Member);
        }
        if is_of_another(&self.texts_by) {
            self.taint = Taint::External;
        }
        self
    }

    /// What a value goes with that a plugin of `owner` stores, or one of the household, after all this. The store has no
    /// place for an author, so what any member wrote is not `trusted` any more once a plugin of the household stored it:
    /// whoever it acts for when it reads that back may be another one.
    fn stored_for(self, owner: Option<Id>) -> Consumed {
        let is_by_a_member = !self.written_by.is_empty();
        let mut read = match owner {
            Some(owner) => self.seen_by(owner),
            None => self,
        };
        if owner.is_none() && is_by_a_member {
            read.consumed.taint = read.consumed.taint.max(EffectiveTaint::Member);
        }
        read.consumed.taint = read.consumed.taint.max(read.taint.into());
        read.consumed
    }

    /// What a plugin of `owner` is given by `reply`, which was stored with `consumed`. The store does not say either whether
    /// a text from the own partition of its owner is in a value: it counts as one (D104).
    fn given_back(owner: Option<Id>, reply: &StateReply, consumed: Consumed) -> Self {
        let is_any = match reply {
            StateReply::Found(_) => true,
            StateReply::Names(names) => !names.is_empty(),
            StateReply::Absent | StateReply::Stored | StateReply::Deleted => false,
        };
        let taint = match consumed.taint {
            EffectiveTaint::Trusted => Taint::Trusted,
            EffectiveTaint::Member | EffectiveTaint::External => Taint::External,
        };
        Self {
            taint,
            consumed,
            has_personal_text: owner.is_some() && is_any,
            ..Self::NOTHING
        }
    }

    /// Whether any of it is from the own partition of another member than `member`.
    pub(crate) fn is_of_another(&self, member: Id) -> bool {
        self.own_of.iter().any(|one| *one != member)
    }
}

fn join_each<T: Copy + PartialEq>(all: &mut Vec<T>, more: &[T]) {
    for one in more {
        if !all.contains(one) {
            all.push(*one);
        }
    }
}

/// What the process of an instance was given since it was started, by any of its tasks. Nobody knows what of it the
/// process goes on with, so all of it counts for each of its tasks, those that run beside the one that read it included
/// (D219). Each clone is that of the same process.
#[derive(Clone, Default)]
pub(crate) struct Process(Arc<Mutex<Given>>);

struct Given {
    all: HasRead,
    /// The record of each task that began in it.
    tasks: Vec<Weak<Mutex<HasRead>>>,
}

impl Default for Given {
    fn default() -> Self {
        Self {
            all: HasRead::NOTHING,
            tasks: Vec::new(),
        }
    }
}

impl Process {
    /// [`is_given`](Given::is_given), unless the process has something of another member than `member`: one look and one
    /// mark, with nothing between them.
    fn is_given_for(&self, member: Id, task: &Arc<Mutex<HasRead>>, more: &HasRead) -> bool {
        let mut given = self.given();
        let is_free = !given.all.is_of_another(member);
        if is_free {
            given.is_given(task, more);
        }
        is_free
    }

    /// Notes what `task` was given before.
    fn is_joined_by(&self, task: &Arc<Mutex<HasRead>>) {
        self.given().is_given(task, &HasRead::NOTHING);
    }

    /// What a value goes with that the process stores now, as a plugin of `owner`, or of the household.
    pub(crate) fn stores_with(&self, owner: Option<Id>) -> Consumed {
        self.given().all.clone().stored_for(owner)
    }

    /// Notes what the process, a plugin of `owner` or of the household, is given by `reply`, which was stored with
    /// `consumed`. It is of no task, so it counts for each of them.
    pub(crate) fn is_given_back(&self, owner: Option<Id>, reply: &StateReply, consumed: Consumed) {
        let more = HasRead::given_back(owner, reply, consumed);
        self.given().is_marked(&more);
    }

    fn given(&self) -> MutexGuard<'_, Given> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Given {
    /// Notes `more`, and what `task` was given before, for the process and for each of its tasks. What a task is marked
    /// with stays with it when the process is gone.
    fn is_given(&mut self, task: &Arc<Mutex<HasRead>>, more: &HasRead) {
        self.all.join(&locked(task).clone());
        let is_it = |one: &Weak<_>| std::ptr::eq(one.as_ptr(), Arc::as_ptr(task));
        if !self.tasks.iter().any(is_it) {
            self.tasks.push(Arc::downgrade(task));
        }
        self.is_marked(more);
    }

    /// Notes `more` for the process and for each of its tasks.
    fn is_marked(&mut self, more: &HasRead) {
        let Self { all, tasks } = self;
        all.join(more);
        tasks.retain(|one| match one.upgrade() {
            Some(one) => {
                locked(&one).join(all);
                true
            }
            None => false,
        });
    }
}

fn locked(read: &Mutex<HasRead>) -> MutexGuard<'_, HasRead> {
    read.lock().unwrap_or_else(PoisonError::into_inner)
}

struct Task {
    instance: Arc<Instance>,
    scope: Scope,
    /// How often the tokens of its member had been revoked together as it began.
    began: u64,
    /// It ends with this one.
    run: Stop,
    /// That of each session of this task, in whatever instance.
    read: Arc<Mutex<HasRead>>,
    /// The process it runs in.
    process: Process,
}

/// One task of an instance, from its first token to its last (`doc/architecture.md` section 9.3). A token that takes the
/// place of one that is over is of the same task: it is good for the same, and what the task read before counts for it.
/// Each clone is the same task.
#[derive(Clone)]
pub struct Session(Arc<Task>);

impl fmt::Debug for Session {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Session")
            .field("scope", self.scope())
            .field("taint", &self.taint())
            .finish_non_exhaustive()
    }
}

impl Session {
    /// What its tokens are good for.
    pub fn scope(&self) -> &Scope {
        &self.0.scope
    }

    /// The taint of all it was given, and of all that its process was.
    pub fn taint(&self) -> Taint {
        let read = locked(&self.0.read).clone();
        read.seen_by(self.scope().member()).taint
    }

    /// What it was given until now, as a call that it makes now has it. What it was given in another instance is from here
    /// on with the process of this one.
    pub(crate) fn has_read(&self) -> HasRead {
        self.0.process.is_joined_by(&self.0.read);
        let read = locked(&self.0.read).clone();
        read.seen_by(self.scope().member())
    }

    /// Notes that it is given `what`. It is said before the task has it, and nothing takes it back. `false`, with nothing
    /// noted, if its process was given something of another member by now: two reads may be on their way at once, and the
    /// task is not to have `what` then.
    pub(crate) fn is_given(&self, what: &HasRead) -> bool {
        let Task { process, read, .. } = &*self.0;
        process.is_given_for(self.scope().member(), read, what)
    }
}

/// Who calls a tool, as the Core knows it: the instance it started, and the token it issued to it. Only a request that
/// was admitted has one.
#[derive(Clone, Debug)]
pub struct Caller {
    instance: Arc<Instance>,
    session: Session,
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
        self.session.scope()
    }

    /// The task it calls for.
    pub fn session(&self) -> &Session {
        &self.session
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
pub(crate) fn may_have_tools(instance: &Instance) -> bool {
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
    /// The kill switch was triggered, and nobody lifted it yet.
    KillSwitch,
    /// The AI process, or the plugin, is that of another member.
    OtherMember,
    /// The task is that of another instance.
    OtherTask,
    /// Actions for an instance that may have no tool.
    NoTools,
    /// The tokens of the member, or all of them, were revoked since the task began.
    TaskOver,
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
            Self::KillSwitch => "the kill switch was triggered",
            Self::OtherMember => "the instance acts for another member",
            Self::OtherTask => "the task is another instance's",
            Self::NoTools => "the instance may have no tool",
            Self::TaskOver => "the tokens of its member were revoked since its task began",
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
    /// It calls no tool, or with other arguments than those of the tool.
    Invalid,
    /// It is for the state of the plugin, and needs no token: it was refused for what it asks.
    State(StateRefused),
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
            Self::Invalid => "call.invalid",
            Self::State(why) => why.audited(),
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
            Self::State(why) => return why.message_key(),
            Self::Missing => "error.token.missing",
            Self::Unknown | Self::OtherPeer | Self::OtherConnection => "error.token.unknown",
            Self::Expired => "error.token.expired",
            Self::Spent => "error.token.spent",
            Self::NoTools => "error.token.no_tools",
            Self::Revoked => "error.token.revoked",
            Self::Malformed => "error.request.malformed",
            Self::Invalid => "error.call.invalid",
        })
    }

    fn retry_class(&self) -> RetryClass {
        match self {
            // What it had begun may be done.
            Self::Revoked => RetryClass::UnknownOutcome,
            Self::State(why) => why.retry_class(),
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
    /// For the state of the plugin itself. It takes nothing from the budget.
    State,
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
    session: Session,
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
    /// The last time the kill switch was triggered, until it is lifted. Nobody gets a token meanwhile.
    stopped: Option<Id>,
    /// Lasts from the start of the Core, or from a lifting of the kill switch, to the next time it is triggered.
    run: Stop,
    /// What each task has read, for as long as the Core runs: one that begins again, in whatever instance, has read it
    /// still.
    read: HashMap<Id, Arc<Mutex<HasRead>>>,
    /// How often the tokens of each member were revoked together.
    revocations: HashMap<Id, u64>,
    /// The entries that the refusals of each instance may still have, and when it last was refused.
    refusals: HashMap<PeerUnit, (Entries, Duration)>,
}

impl Table {
    /// What the task `task` has read. Of a task that is over and read nothing there is nothing to keep.
    fn read_by(&mut self, task: Id) -> Arc<Mutex<HasRead>> {
        self.read
            .retain(|_, read| Arc::strong_count(read) > 1 || *locked(read) != HasRead::NOTHING);
        let read = self.read.entry(task);
        Arc::clone(read.or_insert_with(|| Arc::new(Mutex::new(HasRead::NOTHING))))
    }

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

    /// Takes away all tokens of `member`, and ends their tasks.
    fn revoke_all_of(&mut self, member: Id) -> usize {
        *self.revocations.entry(member).or_default() += 1;
        self.revoke(|issued| issued.session.scope().member() == member)
    }

    fn stop_all(&mut self, id: Id) -> usize {
        self.stopped = Some(id);
        self.run.begin();
        self.revoke(|_| true)
    }

    /// Whether the task `session` may have a token.
    fn goes_on(&self, session: &Session) -> Result<(), NotIssued> {
        let member = session.scope().member();
        match &self.suspended {
            _ if self.stopped.is_some() => return Err(NotIssued::KillSwitch),
            None => return Err(NotIssued::NotKnown),
            Some(suspended) if suspended.contains(&member) => {
                return Err(NotIssued::Suspended);
            }
            Some(_) => {}
        }
        let revocations = self.revocations.get(&member).copied();
        if revocations.unwrap_or_default() != session.0.began || session.0.run.has_begun() {
            return Err(NotIssued::TaskOver);
        }
        Ok(())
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
            session: issued.session.clone(),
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
    /// Told each time the kill switch is triggered, for the instances.
    stops: watch::Sender<()>,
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
            stops: watch::Sender::default(),
        }))
    }

    fn table(&self) -> MutexGuard<'_, Table> {
        self.0.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn now(&self) -> Duration {
        self.0.clocks.read().monotonic
    }

    /// Lets the Core issue tokens to `instance` over `connection`, which was just verified, and revokes them all as it
    /// ends. `process` is the one at the other end. The receiver has what is to be sent there.
    pub(crate) fn hold(
        &self,
        instance: &Arc<Instance>,
        connection: &Arc<Connection>,
        process: &Process,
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
            process: process.clone(),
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

    /// Records that a request of `instance` asked for no tool there is, or not with the arguments of the tool. It takes a
    /// call from the budget of its token all the same, if that is good: a peer that tries does so within its budget.
    pub(crate) async fn invalid(
        &self,
        instance: &Arc<Instance>,
        connection: &Arc<Connection>,
        token: Option<&CapabilityToken>,
    ) {
        let of = {
            let mut table = self.table();
            let now = self.now();
            match table.admit(instance, connection, token, Ask::Call, now) {
                Ok(admission) => Some(admission.caller),
                Err((_, of)) => of,
            }
        };
        self.record(instance, of, Ask::Call, TokenRefused::Invalid)
            .await;
    }

    /// Records that a request of the plugin `instance` for its state was refused, and gives what it is told.
    pub(crate) async fn state_refused(
        &self,
        instance: &Arc<Instance>,
        why: StateRefused,
    ) -> ClientError {
        let why = TokenRefused::State(why);
        self.record(instance, None, Ask::State, why).await;
        why.to_client_error()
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

    /// Revokes every token that acts for `member`, and says how many. No task that began before is given another one. It
    /// bars no task that begins after ([`suspend`](Self::suspend)).
    pub fn revoke_all_of(&self, member: Id) -> usize {
        self.table().revoke_all_of(member)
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
        table.revoke_all_of(member)
    }

    /// Lets tokens be issued for `member` again.
    pub fn resume(&self, member: Id) {
        if let Some(suspended) = &mut self.table().suspended {
            suspended.remove(&member);
        }
    }

    /// Triggers the kill switch for the time that `id` names: when this returns no token is good any more, every task is
    /// over, and nobody gets a token before [`lift`](Self::lift). It waits for nothing. Says how many tokens there were.
    ///
    /// It stores nothing: whoever calls it has `core.db` keep it, for the next Core.
    pub(crate) fn stop_all(&self, id: Id) -> usize {
        let revoked = self.table().stop_all(id);
        self.0.stops.send_replace(());
        revoked
    }

    /// The same, unless everything is stopped already: that is of a later time.
    pub(crate) fn stop_all_again(&self, id: Id) {
        {
            let mut table = self.table();
            if table.stopped.is_some() {
                return;
            }
            table.stop_all(id);
        }
        self.0.stops.send_replace(());
    }

    /// Takes over from `core.db`, before [`suspended_are`](Self::suspended_are) is told for the first time, that the kill
    /// switch holds. What this Core was told since is newer, and stays.
    pub(crate) fn was_stopped(&self, id: Id) {
        let mut table = self.table();
        if table.suspended.is_none() && table.stopped.is_none() {
            table.stopped = Some(id);
            table.run.begin();
        }
    }

    /// Lifts the kill switch, unless it was triggered again since `id`. What was revoked stays so: each task begins anew.
    pub(crate) fn lift(&self, id: Id) -> bool {
        let mut table = self.table();
        let is_it = table.stopped == Some(id);
        if is_it {
            table.stopped = None;
            table.run = Stop::default();
        }
        is_it
    }

    /// The last time the kill switch was triggered, until it is lifted.
    pub(crate) fn stopped(&self) -> Option<Id> {
        self.table().stopped
    }

    /// What ends as the kill switch is triggered, for what begins now. `None` while it holds, and before `core.db` said
    /// whether it does: nothing that it stops may begin then.
    pub(crate) fn run(&self) -> Option<Stop> {
        let table = self.table();
        let may_begin = table.suspended.is_some() && table.stopped.is_none();
        may_begin.then(|| table.run.clone())
    }

    /// Hears of each time the kill switch is triggered, once no token is good any more.
    pub(crate) fn stops(&self) -> watch::Receiver<()> {
        self.0.stops.subscribe()
    }

    /// Whether the task `session` goes on, or why not: a request of it that waits for a member (Story 10.6) is refused once
    /// it does not. A task that is over never goes on again, whatever is lifted or begun after.
    pub fn goes_on(&self, session: &Session) -> Result<(), NotIssued> {
        self.table().goes_on(session)
    }
}

/// A verified connection of an instance, over which the Core issues tokens to it.
#[derive(Clone)]
pub struct Held {
    tokens: Tokens,
    instance: Arc<Instance>,
    connection: Weak<Connection>,
    process: Process,
    outbox: mpsc::Sender<CapabilityToken>,
}

impl Held {
    /// Who is at the other end.
    pub fn instance(&self) -> &Instance {
        &self.instance
    }

    /// Begins a task for `grant`, whose tokens are [issued](Self::issue_for) one after the other. One that began before
    /// under the same id, here or in another instance, goes on with what it read: its taint is not washed off by beginning
    /// anew. It has read all that this process was given too, and this process what the task was.
    pub fn begin(&self, grant: Grant) -> Result<Session, NotIssued> {
        let process = self.instance.process();
        if let Some(process) = process {
            if process.member != grant.member {
                return Err(NotIssued::OtherMember);
            }
            if matches!(process.role, AiRole::Researcher { task } if task != grant.task) {
                return Err(NotIssued::OtherTask);
            }
        }
        if self
            .instance
            .owner()
            .is_some_and(|owner| owner != grant.member)
        {
            return Err(NotIssued::OtherMember);
        }
        if !may_have_tools(&self.instance) && !grant.actions.is_empty() {
            return Err(NotIssued::NoTools);
        }
        let provider = process.map(|process| process.provider.clone());
        let (revocations, run, read) = {
            let mut table = self.tokens.table();
            let revocations = table.revocations.get(&grant.member).copied();
            let run = table.run.clone();
            (revocations, run, table.read_by(grant.task))
        };
        self.process.is_joined_by(&read);
        Ok(Session(Arc::new(Task {
            instance: Arc::clone(&self.instance),
            scope: Scope { grant, provider },
            began: revocations.unwrap_or_default(),
            run,
            read,
            process: self.process.clone(),
        })))
    }

    /// Begins a task for `grant` and issues its first token, as [`issue_for`](Self::issue_for) does.
    pub fn issue(&self, grant: Grant) -> Result<Id, NotIssued> {
        self.issue_for(&self.begin(grant)?)
    }

    /// Issues a token for the task `session` of this instance, and has it sent to the peer. Gives what the audit log calls
    /// it, by which it is [revoked](Tokens::revoke): nothing else in the Core has the token itself.
    pub fn issue_for(&self, session: &Session) -> Result<Id, NotIssued> {
        if *session.0.instance != *self.instance {
            return Err(NotIssued::OtherTask);
        }
        let (mut secret, mut random) = ([0; CAPABILITY_TOKEN_LEN], [0; 10]);
        os_random(&mut secret).map_err(|_| NotIssued::NoRandom)?;
        os_random(&mut random).map_err(|_| NotIssued::NoRandom)?;
        let token = CapabilityToken::from_bytes(secret);

        let connection = self.connection.upgrade().ok_or(NotIssued::Ended)?;
        let mut table = self.tokens.table();
        let reading = self.tokens.0.clocks.read();
        let id = Id::new_v7(reading.wall, random).map_err(|_| NotIssued::NoRandom)?;
        table.goes_on(session)?;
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
            session: session.clone(),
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
