//! The one way of a call of a tool, whoever makes it (AD-8, D211; `doc/architecture.md` section 9.2, Story 10.3).
//!
//! The steps are taken in this order, and the first one that refuses ends the call:
//!
//! 1. the schema: the tool there is of that name, and its arguments, of the closed type it declares. Nothing is repaired;
//! 2. the capability token, for an AI process or a plugin: [`Tokens::admit`](crate::tokens::Tokens::admit) decides on the
//!    token itself, and here the call is held to the modules, the partitions and the actions it is good for;
//! 3. the deterministic rules: the tier and the confirmation that the tool declares, which are those of the capability
//!    matrix, and a `call_id` for what writes;
//! 4. the taint, for an AI process or a plugin: a write of a task that read something of a stranger is elevated, and one
//!    in the household of a task that read a text of a member's own partition, unless the same call was done before, which
//!    is then answered with its outcome. Nothing is done for a member by a process that has something of another one.
//!
//! Nothing is done for a member who is locked, in the household either, which others may keep open (D36): that is looked
//! at before the call waits for its file, and again on the thread of the file.
//!
//! A call reaches one file, in a partition of its scope, and what it reads of other modules is in that scope too: for a
//! member, their own partition and that of the household, and for a token no more than it is good for (I5, Story 10.4).
//! No argument names another member's partition. What a tool gives of what it read is made here from the records of the
//! Core, once the entry of the call is in the audit log, and a task is marked with its taint before it has it. A value
//! that is not `trusted` for the member is quoted, with its taint, and an AI process is given no free text of a stranger
//! (D219).
//!
//! What has to be approved by a human is refused, since nothing asks one yet (Story 10.6). What is left is done by
//! `Actions::act` of [`crate::execution`], which has the module at the other end, the entry in the audit log and the first outcome of a call
//! that is asked again. An event reaches its consumer the same way ([`crate::execution`]).
//!
//! Nothing outside this crate implements [`Tools`], so no tool is answered but from here.
//!
//! ```compile_fail,E0277
//! struct Mine;
//! impl vilicus_core::sockets::Tools for Mine {
//!     type Read = ();
//!     fn connected(&self, _: vilicus_core::tokens::Held) {}
//!     fn list(&self, _: &vilicus_core::tokens::Caller) -> Vec<vilicus_proto::mcp::Tool> {
//!         Vec::new()
//!     }
//!     fn read(&self, _: &str, _: &vilicus_proto::mcp::Arguments) -> Result<(), vilicus_proto::mcp::Fault> {
//!         Ok(())
//!     }
//!     async fn call(
//!         &self,
//!         _: &vilicus_core::tokens::Caller,
//!         _: (),
//!         _: Option<vilicus_types::CallId>,
//!     ) -> Result<vilicus_proto::mcp::Object, vilicus_types::ClientError> {
//!         Ok(Default::default())
//!     }
//!     async fn state(
//!         &self,
//!         _: vilicus_core::plugin_state::OwnedPlugin,
//!         _: vilicus_proto::plugin_state::StateRequest,
//!         given: vilicus_core::record::Consumed,
//!     ) -> Result<
//!         (vilicus_proto::plugin_state::StateReply, vilicus_core::record::Consumed),
//!         vilicus_core::plugin_state::StateRefused,
//!     > {
//!         Ok((vilicus_proto::plugin_state::StateReply::Absent, given))
//!     }
//!     async fn remove_state(&self, _: vilicus_core::plugin_state::OwnedPlugin) -> std::io::Result<()> {
//!         Ok(())
//!     }
//! }
//! ```

use vilicus_crypto::sha256;
use vilicus_module_api::{
    Confirmation, Field, FieldKind, ModuleDeclaration, PARTITION_ARGUMENT, Structured, Tool, Value,
};
use vilicus_proto::canonical::CanonicalBytes;
use vilicus_proto::mcp::{self, Arguments, Fault, Object, Property, Scalar, Shown, ShownField};
use vilicus_proto::plugin_state::{StateReply, StateRequest};
use vilicus_proto::value::Cbor;
use vilicus_proto::wire::{self, DecodeError, Wire};
use vilicus_storage::Partition;
use vilicus_types::{
    ActionName, AvailabilityState, CallId, ClientError, ClientFacingError, EffectiveTaint,
    ErrorCode, Id, MessageKey, ModuleName, Principal, RetryClass, Rev, Source, Taint, Tier,
};

use crate::api::{Apis, OwnPartition};
use crate::audit::Audited;
use crate::availability::ModuleUnavailable;
use crate::boundary::{Boundary, HandlerError};
use crate::execution::{ActionError, ActionTimer, OpenFile, Refusal};
use crate::household::Household;
use crate::passkeys::access::{Access, Admitted};
use crate::plugin_state::{OwnedPlugin, PluginStates, StateRefused};
use crate::record::{
    Authority, Call, CallResult, Consumed, Given, GivenRecord, Invocation, RecordChange,
    RecordError, RecordProvenance, repeated_call,
};
use crate::registry::{Registry, action_name, read_call};
use crate::sockets::{Sealed, Tools};
use crate::tokens::{Caller, HasRead, Held, Reach, Tokens};

/// Whoever gives the instances their tokens as they connect.
pub trait Issuer: Send + Sync + 'static {
    /// An instance connected, which is given a token through `held`. It does not block.
    fn connected(&self, held: Held);
}

/// The tools of the registered modules, for whoever may call them.
pub struct Pipeline<I> {
    household: Household,
    tokens: Tokens,
    states: PluginStates,
    issuer: I,
}

/// A call whose schema is right.
#[derive(Clone, Debug)]
pub struct Asked {
    module: &'static ModuleDeclaration,
    tool: &'static Tool,
    action: ActionName,
    reach: Reach,
    arguments: Vec<(&'static str, Value)>,
}

/// The whole of what is asked for, and for whom: what its hash in the audit log is made of, and what tells a call that is
/// asked again from another one under the same id (AD-13, AD-28). A plugin has the same ids for every member it acts for.
struct Meant<'a> {
    member: Id,
    asked: &'a Asked,
}

impl Wire for Meant<'_> {
    fn to_cbor(&self) -> Cbor {
        let asked = self.asked;
        let arguments = asked.arguments.iter().map(|(name, value)| {
            let value = match value {
                Value::Null => Cbor::Null,
                Value::Integer(number) => number.to_cbor(),
                // No field of a tool is one.
                Value::Real(number) => Cbor::Bytes(number.to_bits().to_be_bytes().to_vec()),
                Value::Text(text) => text.to_cbor(),
                Value::Blob(bytes) => Cbor::Bytes(bytes.clone()),
            };
            (*name, value)
        });
        wire::record([
            ("action", asked.action.as_str().to_owned().to_cbor()),
            ("member", self.member.to_cbor()),
            (
                PARTITION_ARGUMENT,
                name_of(asked.reach).to_owned().to_cbor(),
            ),
            ("arguments", wire::record(arguments)),
        ])
    }

    /// Nothing reads one: only its hash is kept.
    fn from_cbor(_: &Cbor) -> Result<Self, DecodeError> {
        Err(DecodeError::Invalid {
            type_name: "Meant",
            reason: "a call is not read back",
        })
    }
}

/// How the argument of every tool names `reach`.
pub(crate) const fn name_of(reach: Reach) -> &'static str {
    match reach {
        Reach::Own => "own",
        Reach::Household => "household",
    }
}

/// Who makes a call.
enum By<'a> {
    /// An AI process or a plugin, whose token was good for one more.
    Token(&'a Caller),
    /// A member, in a session of their own.
    Member(Id),
}

impl By<'_> {
    /// The member the call is for.
    fn member(&self) -> Id {
        match self {
            Self::Token(caller) => caller.scope().member(),
            Self::Member(member) => *member,
        }
    }

    /// Whether it may read what is in the partition `reach` at all.
    fn reaches(&self, reach: Reach) -> bool {
        match self {
            Self::Member(_) => true,
            Self::Token(caller) => caller.scope().partitions().contains(&reach),
        }
    }

    /// Notes what is in `given` in the task and its process, before it has it. `false` if it is not to have it
    /// ([`Session::is_given`](crate::tokens::Session::is_given)).
    fn is_given(&self, given: &Given) -> bool {
        let Self::Token(caller) = self else {
            return true;
        };
        let mut all = HasRead::NOTHING;
        for record in &given.records {
            let (seen, taint) = record.taint_for(self.member());
            let own_of = match record.partition {
                Partition::Member(member) => vec![member],
                Partition::Household | Partition::Home => Vec::new(),
            };
            let RecordProvenance { labels, author, .. } = &record.provenance;
            let is_trusted = |label| label == Taint::Trusted;
            let author = || author.iter().copied();
            let written_by = author().filter(|_| is_trusted(labels.taint()));
            let texts_by = author().filter(|_| record.has_text() && is_trusted(labels.overall()));
            all.join(&HasRead {
                written_by: written_by.collect(),
                texts_by: texts_by.collect(),
                taint,
                consumed: Consumed {
                    data_types: record.provenance.data_types.clone(),
                    taint: seen,
                },
                has_personal_text: !own_of.is_empty() && record.has_text(),
                own_of,
            });
        }
        caller.session().is_given(&all)
    }

    /// What it was given until now. Taint holds back an AI process and a plugin alone (I21).
    fn has_read(&self) -> HasRead {
        match self {
            Self::Token(caller) => caller.session().has_read(),
            Self::Member(_) => HasRead::NOTHING,
        }
    }

    /// The call it makes, having read `read`.
    fn call(&self, read: HasRead) -> Call {
        let (principal, source, authority) = match self {
            Self::Member(member) => (
                Principal::Member,
                Source::Member(*member),
                Authority::OwnAction { member: *member },
            ),
            Self::Token(caller) => {
                let (scope, member) = (caller.scope(), Some(caller.scope().member()));
                let (principal, source, author) = match caller.instance().plugin_id() {
                    Some(plugin) => (Principal::Plugin, Source::Plugin(plugin), None),
                    None => (Principal::AiTask, Source::AiTask(scope.task()), member),
                };
                let authority = Authority::Unapproved {
                    author,
                    acting_for: member,
                };
                (principal, source, authority)
            }
        };
        Call {
            principal,
            source,
            session: read.taint,
            consumed: read.consumed,
            authority,
            read: Vec::new(),
            implicit_inputs: Vec::new(),
        }
    }
}

/// Why the pipeline ends a call whose schema is right.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Denied {
    /// The token is not good for the module.
    Module,
    /// It is not good for the partition.
    Partition,
    /// It is not good for the action.
    Action,
    /// The action is for a human alone.
    HumanOnly,
    /// It has to be approved by a human, and nothing asks one yet.
    NeedsApproval,
    /// It writes, and has no `call_id`.
    NoCallId,
    /// The process has something from the own partition of another member.
    OtherMember,
}

impl Denied {
    #[cfg(test)]
    pub(crate) const ALL: [Self; 7] = [
        Self::Module,
        Self::Partition,
        Self::Action,
        Self::HumanOnly,
        Self::NeedsApproval,
        Self::NoCallId,
        Self::OtherMember,
    ];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Module => "scope.module",
            Self::Partition => "scope.partition",
            Self::Action => "scope.action",
            Self::HumanOnly => "action.human_only",
            Self::NeedsApproval => "approval.needed",
            Self::NoCallId => "call.no_id",
            Self::OtherMember => "process.other_member",
        }
    }
}

impl ClientFacingError for Denied {
    fn code(&self) -> ErrorCode {
        ErrorCode::from_static(self.as_str())
    }

    fn message_key(&self) -> MessageKey {
        MessageKey::from_static(match self {
            Self::Module => "error.scope.module",
            Self::Partition => "error.scope.partition",
            Self::Action => "error.scope.action",
            Self::HumanOnly => "error.action.human_only",
            Self::NeedsApproval => "error.approval.needed",
            Self::NoCallId => "error.call.no_id",
            Self::OtherMember => "error.process.other_member",
        })
    }

    fn retry_class(&self) -> RetryClass {
        RetryClass::NotRetryable
    }
}

/// Step 2, as far as the token itself has not decided.
fn check_scope(caller: &Caller, asked: &Asked) -> Result<(), Denied> {
    let scope = caller.scope();
    let is_module = |module: &ModuleName| module.as_str() == asked.module.name;
    if !scope.modules().iter().any(is_module) {
        Err(Denied::Module)
    } else if !scope.partitions().contains(&asked.reach) {
        Err(Denied::Partition)
    } else if !scope.actions().contains(&asked.action) {
        Err(Denied::Action)
    } else {
        Ok(())
    }
}

/// Step 3.
fn check_rules(tool: &Tool, call_id: Option<CallId>) -> Result<(), Denied> {
    match (tool.tier, tool.confirmation) {
        (Tier::HumanOnly, _) => Err(Denied::HumanOnly),
        (Tier::Irreversible, _) | (_, Confirmation::Light) => Err(Denied::NeedsApproval),
        (Tier::ReversibleWrite, Confirmation::None) if call_id.is_none() => Err(Denied::NoCallId),
        (Tier::Read | Tier::ReversibleWrite, Confirmation::None) => Ok(()),
    }
}

/// Step 4: whether a call of `tier` in the partition `reach` is let through as it is, by a task that read `read`.
fn check_taint(tier: Tier, reach: Reach, read: &HasRead) -> Result<(), Denied> {
    let is_elevated = match reach {
        Reach::Household => read.taint == Taint::External || read.has_personal_text,
        Reach::Own => read.taint == Taint::External,
    };
    match tier {
        Tier::ReversibleWrite | Tier::Irreversible | Tier::HumanOnly if is_elevated => {
            Err(Denied::NeedsApproval)
        }
        _ => Ok(()),
    }
}

impl<I> Pipeline<I> {
    /// The tools of the modules of the Core whose logins are `access`, once it runs. `issuer` gives the tokens.
    pub fn new(access: &Access, issuer: I) -> Self {
        let household = access.household().clone();
        Self {
            tokens: access.tokens().clone(),
            states: PluginStates::new(household.clone(), access.tokens().clone()),
            household,
            issuer,
        }
    }

    fn registry(&self) -> Option<Registry> {
        let execution = self.household.execution()?;
        Some(execution.handlers().registry())
    }

    /// Step 1.
    fn read_asked(&self, name: &str, arguments: &Arguments) -> Result<Asked, Fault> {
        let registry = self.registry().ok_or(Fault::InvalidParams)?;
        let (module, tool, action) = tools(&registry)
            .find(|(_, _, action)| action.as_str() == name)
            .ok_or(Fault::InvalidParams)?;
        let (reach, arguments) = read_call(tool, arguments)?;
        Ok(Asked {
            module,
            tool,
            action,
            reach,
            arguments,
        })
    }

    /// Runs the tool `name` for the member whose request `by` is, in a session of theirs.
    pub async fn call_by_member(
        &self,
        by: &Admitted,
        name: &str,
        arguments: &Arguments,
        call_id: CallId,
    ) -> Result<Object, ClientError> {
        let asked = self
            .read_asked(name, arguments)
            .map_err(|_| InvalidCall.to_client_error())?;
        self.run(By::Member(by.member()), asked, Some(call_id))
            .await
    }

    /// Steps 2 to 4, then the call.
    async fn run(
        &self,
        by: By<'_>,
        asked: Asked,
        call_id: Option<CallId>,
    ) -> Result<Object, ClientError> {
        let Some(execution) = self.household.execution() else {
            return Err(told(&Refusal::Stopping));
        };
        let not_made = || told(&Refusal::Audit(crate::audit::Unrecorded::NotMade));
        let member = by.member();
        let meant = Meant {
            member,
            asked: &asked,
        };
        let canonical =
            CanonicalBytes::encode(&meant).map_err(|_| InvalidCall.to_client_error())?;
        let audited = Audited::new(asked.action.clone(), asked.tool.tier, &meant);
        let mut audited = audited.map_err(|_| not_made())?;
        let read = by.has_read();
        let is_elevated = check_taint(asked.tool.tier, asked.reach, &read).is_err();
        let is_of_another = read.is_of_another(member);
        let call = by.call(read);
        let mut checked = Ok(());
        if let By::Token(caller) = &by {
            audited = audited.under_token(caller.token());
            checked = check_scope(caller, &asked);
        }
        checked = checked.and_then(|()| check_rules(asked.tool, call_id));
        if is_of_another {
            checked = checked.and(Err(Denied::OtherMember));
        }
        if let Err(denied) = checked {
            // Said by the log when it fails: the call did nothing.
            execution.record_refusal(call, audited, &denied).await;
            return Err(denied.to_client_error());
        }
        let mut stamper = self.household.stamper();
        let call_id = match call_id {
            Some(call_id) => call_id,
            // A read, which nobody asks for again under its id.
            None => {
                let id = Id::new_v7(stamper.now(), stamper.id_random());
                id.map_err(|_| not_made())?.into()
            }
        };
        let invocation = Invocation {
            call_id,
            request_hash: Some(sha256(canonical.as_bytes())),
            delivery: None,
            audited,
        };
        let partition = match asked.reach {
            Reach::Own => Partition::Member(member),
            Reach::Household => Partition::Household,
        };
        let module = ModuleName::from_static(asked.module.name);
        let is_unlocked = self.household.serves(member, partition);
        let writers = execution.writers(partition).filter(|_| is_unlocked);
        let Some(writers) = writers else {
            let state = match execution.states().state(&module, partition) {
                _ if !is_unlocked => AvailabilityState::Locked,
                AvailabilityState::Ready => AvailabilityState::Opening,
                state => state,
            };
            let unavailable = ModuleUnavailable::of(module, partition, state);
            let refusal = unavailable.map_or(Refusal::NotOpen, Refusal::Unavailable);
            let (call, audited) = (call, invocation.audited);
            execution.record_refusal(call, audited, &refusal).await;
            return Err(told(&refusal));
        };
        let (handlers, tool) = (execution.handlers(), asked.tool);
        let is_for_household = by.reaches(Reach::Household);
        let (household, of) = (self.household.clone(), module.clone());
        let task = match &by {
            By::Token(caller) => Some((self.tokens.clone(), caller.session().clone())),
            By::Member(_) => None,
        };
        let job = move |file: &OpenFile<'_>, call: &Call, invocation: &Invocation| {
            // They may have locked while it waited for its turn, and others keep the household open.
            if !household.serves(member, partition)
                && let Some(locked) =
                    ModuleUnavailable::of(of, partition, AvailabilityState::Locked)
            {
                return Err(HandlerError::Unavailable(locked));
            }
            // Or everything was stopped, or they were suspended, and they unlocked again since. From here on the call
            // ends within its time, whatever is triggered.
            if let Some((tokens, session)) = &task
                && tokens.goes_on(session).is_err()
            {
                return Err(HandlerError::Refused(RecordError::TaskOver));
            }
            // What was done before the task was tainted is told all the same: that does nothing anew.
            if is_elevated {
                let earlier = repeated_call(file.handle, call, invocation);
                return match earlier.map_err(HandlerError::Refused)? {
                    Some(earlier) => Ok(CallResult::Deduplicated(earlier)),
                    None => Err(HandlerError::Refused(RecordError::NeedsApproval)),
                };
            }
            let may_read_household =
                is_for_household && household.serves(member, Partition::Household);
            let own = file
                .boundary
                .apis
                .map(|apis| (apis, OwnPartition(apis.files)));
            let boundary = match &own {
                Some((apis, files)) if !may_read_household => Boundary {
                    apis: Some(Apis { files, ..*apis }),
                    ..file.boundary
                },
                _ => file.boundary,
            };
            handlers.call_tool(
                &boundary,
                file.handle,
                tool.name,
                &asked.arguments,
                call,
                invocation,
                &mut *stamper,
            )
        };
        let actions = execution.actions();
        let acted = actions.act(
            ActionTimer::start(),
            &writers,
            &module,
            (call, invocation),
            job,
        );
        let given = acted.await.map(|(done, _)| done);
        // What a tool that writes gives is in no answer.
        if let (Tier::Read, Ok(CallResult::Committed(outcome))) = (tool.tier, &given)
            && !by.is_given(&outcome.given)
        {
            return Err(Denied::OtherMember.to_client_error());
        }
        answer(tool.tier, member, given)
    }
}

/// Every tool of `registry`, with the name a caller has for it, which is that of its action.
fn tools(
    registry: &Registry,
) -> impl Iterator<Item = (&'static ModuleDeclaration, &'static Tool, ActionName)> + use<> {
    let modules = registry.modules().iter().copied();
    modules.flat_map(|module| {
        let tools = module.tools.iter();
        tools.filter_map(move |tool| Some((module, tool, action_name(module, tool.name)?)))
    })
}

/// What the caller is told of how its call ended. A call that is asked again is told what it changed the first time.
fn answer(
    tier: Tier,
    member: Id,
    acted: Result<CallResult<()>, ActionError<()>>,
) -> Result<Object, ClientError> {
    let refusal = match acted {
        Ok(CallResult::Committed(outcome)) => {
            return Ok(match tier {
                Tier::Read => shown(outcome.given, member),
                _ => changed(&outcome.changes),
            });
        }
        Ok(CallResult::Deduplicated(earlier)) => return Ok(changed(&earlier.changes)),
        // Of a consumer alone.
        Ok(CallResult::AlreadyConsumed) => return Ok(changed(&[])),
        // It is done, and asking again would not have its entry recorded sooner (D172).
        Err(ActionError::Unaudited { outcome: Ok(_), .. }) => {
            return Err(Unanswered::NotRecorded.to_client_error());
        }
        Err(ActionError::Unknown) => return Err(Unanswered::Unknown.to_client_error()),
        Err(ActionError::Refused(refusal))
        | Err(ActionError::Unaudited {
            outcome: Err(refusal),
            ..
        }) => refusal,
    };
    Err(told(&refusal))
}

/// What the caller of a tool that reads is given for `member`: each value as it is if it is `trusted` for them, and quoted
/// otherwise (D37, D219).
pub(crate) fn shown(given: Given, member: Id) -> Object {
    let (has_more, after) = (given.has_more, given.after);
    let records = given.records.into_iter().map(|mut record| {
        let fields = std::mem::take(&mut record.fields).into_iter();
        let fields = fields.map(|(field, value)| ShownField {
            name: field.name,
            value: scalar(value),
            taint: match record.taint_of(field, member) {
                EffectiveTaint::Trusted => None,
                seen => Some(seen.as_str()),
            },
        });
        let fields = fields.collect();
        let GivenRecord {
            module,
            table,
            rev,
            left_out,
            withheld,
            provenance,
            ..
        } = record;
        Shown {
            kind: format!("{module}.{table}"),
            id: provenance.id,
            revision: rev.map(Rev::get),
            fields,
            left_out,
            withheld,
        }
    });
    mcp::has_read(records, has_more, after)
}

/// `value` as the arguments of a tool have it.
fn scalar(value: Value) -> Option<Scalar> {
    match value {
        Value::Integer(number) => Some(Scalar::Integer(number)),
        Value::Text(text) => Some(Scalar::Text(text)),
        Value::Blob(bytes) => {
            let id = <[u8; 16]>::try_from(bytes.as_slice()).ok()?;
            Some(Scalar::Text(Id::from_bytes(id).ok()?.to_string()))
        }
        // No field of a module holds a real number.
        Value::Null | Value::Real(_) => None,
    }
}

/// What the caller is given of `changes`.
fn changed(changes: &[RecordChange]) -> Object {
    let changed = changes
        .iter()
        .map(|change| (change.id, change.after.map(Rev::get)));
    mcp::changed(changed)
}

fn told(refusal: &Refusal) -> ClientError {
    refusal.to_client_error()
}

/// A call of no tool, or with other arguments than those of the tool.
pub(crate) struct InvalidCall;

impl ClientFacingError for InvalidCall {
    fn code(&self) -> ErrorCode {
        ErrorCode::from_static("call.invalid")
    }

    fn message_key(&self) -> MessageKey {
        MessageKey::from_static("error.call.invalid")
    }

    fn retry_class(&self) -> RetryClass {
        RetryClass::NotRetryable
    }
}

/// Why a call that may have had its effect is not answered with it. Neither says to send it again as if it had none.
enum Unanswered {
    /// It is done, and its entry is not known to be recorded.
    NotRecorded,
    /// Nobody knows. The same call, under the same id, is answered with its first outcome.
    Unknown,
}

impl ClientFacingError for Unanswered {
    fn code(&self) -> ErrorCode {
        ErrorCode::from_static(match self {
            Self::NotRecorded => "call.done_not_recorded",
            Self::Unknown => "call.unknown_outcome",
        })
    }

    fn message_key(&self) -> MessageKey {
        MessageKey::from_static(match self {
            Self::NotRecorded => "error.call.done_not_recorded",
            Self::Unknown => "error.call.unknown_outcome",
        })
    }

    fn retry_class(&self) -> RetryClass {
        match self {
            Self::NotRecorded => RetryClass::NotRetryable,
            Self::Unknown => RetryClass::UnknownOutcome,
        }
    }
}

impl<I: Send + Sync + 'static> Sealed for Pipeline<I> {}

impl<I: Issuer> Tools for Pipeline<I> {
    type Read = Asked;

    fn connected(&self, held: Held) {
        self.issuer.connected(held);
    }

    /// Those its token is good for.
    fn list(&self, caller: &Caller) -> Vec<mcp::Tool> {
        let scope = caller.scope();
        let Some(registry) = self.registry() else {
            return Vec::new();
        };
        let reaches: Vec<&str> = scope.partitions().iter().copied().map(name_of).collect();
        let is_of = |module: &ModuleDeclaration, action: &ActionName| {
            let mut modules = scope.modules().iter();
            modules.any(|one| one.as_str() == module.name) && scope.actions().contains(action)
        };
        tools(&registry)
            .filter(|(module, _, action)| is_of(module, action))
            .map(|(_, tool, action)| mcp::Tool {
                name: action.as_str().to_owned().into(),
                description: tool.matrix_row.action,
                input_schema: schema(tool, &reaches),
            })
            .collect()
    }

    fn read(&self, name: &str, arguments: &Arguments) -> Result<Asked, Fault> {
        self.read_asked(name, arguments)
    }

    async fn call(
        &self,
        caller: &Caller,
        asked: Asked,
        call_id: Option<CallId>,
    ) -> Result<Object, ClientError> {
        self.run(By::Token(caller), asked, call_id).await
    }

    /// It is no action on the data of a member or of the household: none of the steps but the first is for it (D216).
    async fn state(
        &self,
        plugin: OwnedPlugin,
        asked: StateRequest,
        consumed: Consumed,
    ) -> Result<(StateReply, Consumed), StateRefused> {
        self.states.act(plugin, asked, consumed).await
    }

    async fn remove_state(&self, plugin: OwnedPlugin) -> std::io::Result<()> {
        self.states.remove(plugin).await
    }
}

/// The JSON Schema of the arguments of `tool`, which may act in the partitions `reaches`.
fn schema(tool: &Tool, reaches: &[&str]) -> mcp::Json {
    let partition = (PARTITION_ARGUMENT, Property::OneOf(reaches), true);
    let fields = tool.arguments.iter();
    let fields = fields.map(|field| (field.name, property_of(field), !field.optional));
    mcp::closed_schema([partition].into_iter().chain(fields))
}

fn property_of(field: &Field) -> Property<'static> {
    match field.kind {
        FieldKind::FreeText { max_len } => Property::Text { max_len },
        FieldKind::Structured(kind) => match kind {
            Structured::Enumeration(names) => Property::OneOf(names),
            Structured::Integer { min, max } => Property::Integer { min, max },
            Structured::Date => Property::Date,
            Structured::Timestamp => Property::Timestamp,
            Structured::Uuid => Property::Uuid,
            Structured::ReviewedVocabulary(name) => Property::Label(name),
        },
    }
}

#[cfg(test)]
mod tests;
