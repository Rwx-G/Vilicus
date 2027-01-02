//! The kill switch and the resume after it (FR-30, D31, D86, D101, D218; Story 10.9).
//!
//! # What it stops
//!
//! Everything that acts for a member without them: every capability token is revoked, every task is over, and every
//! instance of an AI process or of a plugin is cut off and stopped ([`Instances`](crate::instances::Instances)). What the
//! members unlocked is locked. They stay signed in, and may unlock again: people go on, and the assistants do not.
//!
//! # The order
//!
//! 1. [`Tokens::stop_all`] bars new tokens and instances, and revokes the tokens there are, under one lock. An instance
//!    that is being started finds that, or is found by it.
//! 2. Every member is locked, and every page is told to look again.
//! 3. `core.db` stores it, with the alert to the adults and the audit entry.
//! 4. Whoever triggered it is told.
//!
//! The first two wait for nothing that can hang or fail: no lock that is held over a wait, no `core.db`, no audit log. So
//! it stops everything where `core.db` is not even open. When the third fails, everything stays stopped until the Core
//! ends, and whoever triggered it is told that it is no more than that.
//!
//! # Who
//!
//! Anybody in a session of their own, the instance admin too, or root at the host. No passphrase and no passkey is asked
//! for: whoever takes a session can stop the assistants with it, which an adult undoes, and nobody who has to stop them
//! searches for a passkey. Nothing that has a capability token gets here: this is no tool, and no message of a module, of
//! a plugin or of an AI process asks for it.
//!
//! # The resume
//!
//! An adult, with a step-up that names the last time it was triggered, so one that was confirmed for an earlier time
//! lifts no later one. Whoever may acknowledge a clock jump may do it ([`Part`]): not somebody who is suspended, who is
//! no member yet or whose account is being recovered. Root cannot, and neither can the instance admin: that is what keeps
//! whoever has the host from undoing what the household stopped. A household whose adults all lost their passkeys has one
//! back first.
//!
//! It brings back no token, no task and no instance. Each begins anew.

use tokio::time::timeout;
use vilicus_proto::client::{
    KillSwitchInForce, KillSwitchScope, KillSwitchStatus, KillSwitchToLift,
};
use vilicus_proto::value::Cbor;
use vilicus_proto::wire::{self, DecodeError, Fields, Wire};
use vilicus_storage::KillSwitchRow;

use super::*;
use crate::audit::{Audited, Unrecorded};
use crate::passkeys::step_up::{Done, Undone};
use crate::suspension::Part;

/// How long `core.db` has to say how the kill switch is kept, before whoever asks is told what memory knows.
/// `[ASSUMPTION]`
const READING: Duration = Duration::from_secs(5);

/// Who triggered it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TriggeredBy {
    /// Whoever is in a session of this account, which may be that of the instance admin.
    Member(Id),
    /// Root, at the host.
    Host,
}

impl TriggeredBy {
    pub(super) fn event(self, audited: &Audited, outcome: AuditOutcome) -> Event<'_> {
        let standing = Standing::Emergency;
        match self {
            Self::Member(member) => Event::InSession {
                member,
                audited,
                standing,
                outcome,
            },
            Self::Host => Event::Command {
                audited,
                standing,
                outcome,
            },
        }
    }
}

/// How what was triggered is kept. Everything is stopped in each case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Triggered {
    /// It holds until an adult lifts it, and its entry is in the audit log or on its way there.
    Recorded,
    /// The same, and nobody knows whether the audit log will have its entry, or it has none: the account triggered it too
    /// often.
    Unrecorded,
    /// It could not be stored: it holds until the Core ends.
    NotKept,
}

impl Access {
    /// Triggers the kill switch (the module documentation). Whoever calls it has it run to its end.
    pub(crate) async fn trigger_kill_switch(&self, by: TriggeredBy) -> Triggered {
        self.stop_everything();
        let action = const { ActionName::from_static("kill_switch.trigger") };
        let scope = KillSwitchScope::Everything;
        // Nobody is asked for a passkey, so a session alone could fill the log, and the spool of an audit writer that is away.
        let has_entry = match by {
            TriggeredBy::Member(member) => self.has_entry(Counted::KillSwitch(member)),
            TriggeredBy::Host => true,
        };
        // It fails on what is too large alone.
        let audited = Audited::new(action, Tier::HumanOnly, &scope);
        let Some(audited) = audited.ok().filter(|_| has_entry) else {
            return match self.keep_stopped(by, None).await {
                Ok(()) => Triggered::Unrecorded,
                Err(_) => Triggered::NotKept,
            };
        };
        let trail = &self.0.trail;
        let owed = trail.made(by.event(&audited, AuditOutcome::Done)).ok();
        if let Err(error) = self.keep_stopped(by, owed.clone()).await {
            log::line(format_args!(
                "the kill switch holds until the Core ends, since it could not be stored: {error}"
            ));
            let failed = AuditOutcome::Failed(ApiError::KillSwitchNotKept.code());
            // The log says when there is none.
            let _ = trail.record(by.event(&audited, failed)).await;
            return Triggered::NotKept;
        }
        match self.recorded(by, &audited, owed).await {
            Ok(()) => Triggered::Recorded,
            Err(_) => Triggered::Unrecorded,
        }
    }

    /// Stops everything, until the Core ends. It waits for nothing.
    fn stop_everything(&self) {
        let revoked = self.tokens().stop_all(self.new_switch());
        let closings = self.household().begin_to_lock_all();
        self.state().streams.everything_changed();
        log::line(format_args!(
            "the kill switch was triggered: {revoked} capability token(s) revoked, {} member(s) locked",
            closings.len()
        ));
        for closing in closings {
            // A change of the passphrase that waits to be confirmed holds keys of the member (D207).
            self.state().changing.forget(closing.member());
            let (access, running) = (self.clone(), self.0.trail.begin());
            tokio::spawn(async move {
                let _running = running;
                let how = Authentication::WindowEnded;
                access.household().finish_locking(closing, how).await;
            });
        }
    }

    /// What names this time it is triggered. There is one whatever the clock and the random numbers of the host do: each
    /// has to differ from the last alone.
    fn new_switch(&self) -> Id {
        let now = self.0.clocks.read();
        let mut random = [0; 10];
        if os_random(&mut random).is_err() {
            let since = now.monotonic.as_nanos().to_le_bytes();
            for (byte, of_the_time) in random.iter_mut().zip(since) {
                *byte = of_the_time;
            }
        }
        Id::new_v7(now.wall, random)
            .or_else(|_| Id::new_v7(UtcMillis::UNIX_EPOCH, random))
            .unwrap_or(const { first_id() })
    }

    /// Has `core.db` keep that everything is stopped, with the alert and with `owed`, the entry of it.
    async fn keep_stopped(
        &self,
        by: TriggeredBy,
        owed: Option<OwedEntry>,
    ) -> Result<(), CoreDbError> {
        let core_db = self.0.core_db.get().ok_or(CoreDbError::Closed)?;
        let access = self.clone();
        let stored = core_db.transaction(move |tables, at| {
            // Each job stores the last time that memory has, so it does not matter which of two is first. There is none
            // where somebody lifted it since.
            if let Some(id) = access.tokens().stopped() {
                if tables.kill_switch()?.is_none() {
                    let member = match by {
                        TriggeredBy::Member(member) => match queue::recipient_of(tables, member)? {
                            AlertRecipient::Member(member) => Some(member),
                            AlertRecipient::InstanceAdmin => None,
                        },
                        TriggeredBy::Host => None,
                    };
                    let alert = AdultsAlert::KillSwitchTriggered {
                        member,
                        from_host: by == TriggeredBy::Host,
                        at,
                    };
                    queue::raise(tables, &alert.into(), 1, at)?;
                }
                tables.set_kill_switch(&KillSwitchRow {
                    id,
                    triggered_at: at,
                })?;
            }
            owed.map_or(Ok(()), |owed| keep_entry(tables, &owed))
        });
        stored.await
    }

    /// Has the audit log take the entry of what was triggered: `owed`, which `core.db` has, if it could be made.
    async fn recorded(
        &self,
        by: TriggeredBy,
        audited: &Audited,
        owed: Option<OwedEntry>,
    ) -> Result<(), Unrecorded> {
        let trail = &self.0.trail;
        let Some(owed) = owed else {
            let again = trail.record(by.event(audited, AuditOutcome::Done));
            return again.await.map(drop);
        };
        let appended = trail.append(&owed, Standing::Emergency).await;
        let is_forgotten = match self.0.core_db.get() {
            Some(core_db) if appended.is_ok() => {
                core_db.entry_recorded(owed.entry().id).await.is_ok()
            }
            _ => false,
        };
        if !is_forgotten {
            // `core.db` has it, and it is sent again.
            trail.owes_core_entry();
        }
        appended.map(drop)
    }

    /// Whether the kill switch holds, for the member `by`. Where `core.db` does not say, and memory knows that it does, that
    /// is told, as one that is not stored and that nobody lifts now.
    pub(crate) async fn kill_switch(&self, by: &Admitted) -> Result<KillSwitchStatus, ApiError> {
        let read = timeout(READING, self.kill_switch_kept(by.member)).await;
        let read = read.unwrap_or(Err(ApiError::StorageUnavailable));
        let in_force = match (read, self.tokens().stopped()) {
            (Ok(in_force), _) => in_force,
            (Err(_), Some(switch)) => Some(KillSwitchInForce {
                switch,
                since: None,
                is_kept: false,
                may_lift: false,
            }),
            (Err(refused), None) => return Err(refused),
        };
        Ok(KillSwitchStatus { in_force })
    }

    /// How the kill switch holds, for the member `member`, if it does.
    async fn kill_switch_kept(&self, member: Id) -> Result<Option<KillSwitchInForce>, ApiError> {
        // Until this was read, memory may not know of a time before this Core.
        drop(self.known().await?);
        let Some(switch) = self.tokens().stopped() else {
            return Ok(None);
        };
        let read = self
            .core_db()?
            .passkeys(move |tables| Ok((tables.kill_switch()?, Part::of(tables, member)?)));
        let (row, part) = read.await.map_err(|_| ApiError::StorageUnavailable)?;
        let row = row.filter(|row| row.id == switch);
        Ok(Some(KillSwitchInForce {
            switch,
            since: row.map(|row| row.triggered_at),
            is_kept: row.is_some(),
            may_lift: part.may_acknowledge,
        }))
    }

    /// Asks the member `by` to confirm that the kill switch they were shown is lifted.
    pub(crate) async fn begin_to_resume(
        &self,
        by: &Admitted,
        asked: KillSwitchToLift,
    ) -> Result<StepUpPrompt, ApiError> {
        let shown = self.kill_switch_kept(by.member).await?;
        let shown = shown.filter(|shown| shown.switch == asked.switch);
        let shown = shown.ok_or(ApiError::KillSwitchChanged)?;
        if !shown.may_lift {
            return Err(ApiError::KillSwitchNotTheirs);
        }
        let action = Resume {
            switch: shown.switch,
        };
        self.begin_step_up(by, action, self.lent()).await
    }

    /// Lifts the kill switch `switch`, which the adult `member` confirmed.
    async fn resume(&self, member: Id, switch: Id) -> Result<(), Undone> {
        // Nothing takes what is stored into memory meanwhile.
        let known = self.known().await.map_err(|_| NotDone)?;
        let core_db = self.0.core_db.get().ok_or(NotDone)?;
        let access = self.clone();
        let lifted = core_db.refusable(move |tables, at| {
            if !Part::of(tables, member)?.may_acknowledge {
                return Err(CoreDbError::NotTheirs);
            }
            tables.lift_kill_switch()?;
            queue::raise(
                tables,
                &AdultsAlert::KillSwitchLifted { by: member, at }.into(),
                1,
                at,
            )?;
            // Last, and in the job: one that stores another trigger comes before all of this, or finds it lifted. Where it was
            // triggered again by now, nothing of this is stored, and no adult is told that it was lifted.
            if access.tokens().lift(switch) {
                Ok(())
            } else {
                Err(CoreDbError::KillSwitchChanged)
            }
        });
        let lifted = lifted.await;
        drop(known);
        match lifted {
            Ok(()) => {
                self.state().streams.everything_changed();
                Ok(())
            }
            Err(CoreDbError::NotTheirs | CoreDbError::KillSwitchChanged) => Err(NotDone),
            Err(_) => {
                // It may have been lifted in memory, and nobody knows what the file has: everything stays stopped.
                self.tokens().stop_all_again(switch);
                Err(NotDone)
            }
        }
    }
}

/// An id that is one whatever happens.
const fn first_id() -> Id {
    match Id::new_v7(UtcMillis::UNIX_EPOCH, [0; 10]) {
        Ok(id) => id,
        Err(_) => panic!("the first moment there is has an id"),
    }
}

/// The resume, as it is confirmed.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Resume {
    /// The last time the kill switch was triggered.
    pub(super) switch: Id,
}

impl Wire for Resume {
    fn to_cbor(&self) -> Cbor {
        wire::record([("switch", self.switch.to_cbor())])
    }

    fn from_cbor(value: &Cbor) -> Result<Self, DecodeError> {
        let mut fields = Fields::open(value, "Resume")?;
        let switch = fields.required("switch")?;
        fields.finish()?;
        Ok(Self { switch })
    }
}

impl StepUpAction for Resume {
    const NAME: ActionName = ActionName::from_static("kill_switch.resume");
    type Context = Lent;

    fn run(self, member: Id, lent: Lent) -> Done<'static> {
        Box::pin(async move { lent.access()?.resume(member, self.switch).await })
    }
}
