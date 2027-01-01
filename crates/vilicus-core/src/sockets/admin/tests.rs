//! Story 5.6, AC6: what `vilicus clock acknowledge` asks of the Core, on clocks the test sets.

mod health;

use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use tokio::runtime::Runtime;
use vilicus_crypto::{AdminCodeHash, NewAdminCode, admit_derivation};
use vilicus_proto::admin::{OpenStep, SetupStatus, TokenStatus};
use vilicus_proto::audit::{
    AUDIT_HASH_LEN, AuditEntry, AuditError, AuditFinding, AuditHash, AuditPosition, AuditReceipt,
};
use vilicus_proto::audit_sink::SinkNote;
use vilicus_proto::client::{ApiError, NewMember, RetypedGroups, SetupCode, sample};
use vilicus_proto::exposure::{Exposure, ListenEnd, Listening, OverlayAddress};
use vilicus_proto::one_time_token::OneTimeToken;
use vilicus_proto::session::SessionSecret;
use vilicus_proto::wire::ByteString;
use vilicus_storage::{AdministratorRow, AuditCheckResult};
use vilicus_types::{
    ADULT_VETO_DELAY, AuditFlaw, DeadlineKind, InterfaceName, ONE_TIME_TOKEN_LIFETIME, Principal,
    SuspensionCause, UtcMillis,
};

use super::*;
use crate::alert::{AdultsAlert, Alert};
use crate::audit::Bounds;
use crate::audit::tests::{LONG, Mode, PATIENT, SPOOLING, Writer, hash_of, trail_to};
use crate::bootstrap::Bootstrap;
use crate::clock::Clocks;
use crate::clock::testing::SetClocks;
use crate::core_db::tests::{SMALL, end_of_a_log, new_paths, utc};
use crate::core_db::{BesideNewCoreDb, create};
use crate::deadlines::StartDeadline;
use crate::execution::threads::tests::Joined;
use crate::record::tests::noon;
use crate::record::tests_call::{ella, noe};
use crate::sockets::Peer;
use crate::sockets::tests::runtime;

const HOUR: Duration = Duration::from_secs(60 * 60);
const HOUR_MILLIS: i64 = 60 * 60 * 1000;

/// The service of a Core whose clocks move as the test says.
struct Core {
    runtime: Runtime,
    clocks: Arc<SetClocks>,
    service: AdminService,
    writer: Writer,
    _threads: Joined,
}

impl Core {
    fn new(label: &str) -> Self {
        Self::over(label, Opening::default())
    }

    fn over(label: &str, core_db: Opening) -> Self {
        let paths = new_paths(label);
        let clocks = Arc::new(SetClocks::at(noon()));
        create(&paths, &utc(), BesideNewCoreDb::NewWrappers, &*clocks).expect("created");
        let core_db = Arc::new(core_db);
        let on: Arc<dyn Clocks> = Arc::<SetClocks>::clone(&clocks);
        let of_bootstrap = Arc::clone(&on);
        let threads = Joined::new();
        core_db
            .open(&paths, on, &Arc::default(), &threads)
            .expect("opened");
        let (runtime, writer) = (runtime(), Writer::new());
        let (trail, _) = trail_to(runtime.handle(), &writer, Arc::clone(&core_db), PATIENT);
        let bootstrap = Bootstrap::new(
            Arc::clone(&core_db),
            trail.clone(),
            paths.data,
            of_bootstrap,
        );
        let names = crate::bootstrap::name::tests::over(bootstrap, &trail);
        Self {
            runtime,
            clocks,
            service: AdminService::new(core_db, trail, names),
            writer,
            _threads: threads,
        }
    }

    /// Its trail waits as `bounds` says from now on.
    fn wait_no_longer_than(&mut self, bounds: Bounds) {
        let core_db = Arc::clone(&self.service.core_db);
        let (trail, _) = trail_to(self.runtime.handle(), &self.writer, core_db, bounds);
        let bootstrap = self.service.names.bootstrap.over(trail.clone());
        self.service.names = crate::bootstrap::name::tests::over(bootstrap, &trail);
        self.service.trail = trail;
    }

    fn db(&self) -> &CoreDb {
        self.service.core_db.get().expect("open")
    }

    fn start(&self, deadline: StartDeadline) {
        self.runtime
            .block_on(self.db().start_deadline(deadline))
            .expect("started");
    }

    fn state(&self) -> ClockState {
        match self.answer(AdminRequest::ClockState) {
            Ok(AdminReply::ClockState(state)) => state,
            other => panic!("{other:?}"),
        }
    }

    fn acknowledge(&self, suspension: i64) -> Result<AdminReply, AdminRefused> {
        let last_doubt = self.state().suspension.map_or(0, |shown| shown.last_doubt);
        self.answer(AdminRequest::ClockAcknowledge {
            suspension,
            last_doubt,
        })
    }

    fn answer(&self, request: AdminRequest) -> Result<AdminReply, AdminRefused> {
        self.runtime.block_on(self.service.answer(request))
    }

    fn acknowledged_by_the_instance_admin(&self) -> usize {
        let alerts = self.runtime.block_on(self.db().alerts()).expect("read");
        let expected = Alert::from(AdultsAlert::SuspensionAcknowledged {
            by: Acknowledger::InstanceAdmin,
            is_own: false,
        });
        alerts
            .iter()
            .filter(|queued| queued.alert == expected)
            .count()
    }
}

fn after(time: UtcMillis, millis: i64) -> UtcMillis {
    UtcMillis::from_millis(time.as_millis() + millis).expect("in range")
}

fn veto(ends_at: UtcMillis) -> Vec<PendingDelay> {
    vec![PendingDelay {
        kind: DeadlineKind::AdultVeto,
        ends_at,
    }]
}

#[test]
fn the_state_shows_what_the_operator_decides_on() {
    let core = Core::new("admin-state");
    let quiet = ClockState {
        now: noon(),
        suspension: None,
        delays: Vec::new(),
    };
    assert_eq!(core.state(), quiet);

    core.start(StartDeadline::AdultVeto {
        change: ella(),
        by: ella(),
    });
    // Not a security delay: nobody has to know of it to acknowledge.
    core.start(StartDeadline::RequestExpiry { request: ella() });
    let day = i64::try_from(ADULT_VETO_DELAY.as_millis()).expect("a day");
    assert_eq!(core.state().delays, veto(after(noon(), day)));

    core.clocks.pass(HOUR);
    core.clocks.move_wall(48 * HOUR_MILLIS);
    let state = core.state();
    assert_eq!(state.now, after(noon(), 49 * HOUR_MILLIS));
    let suspension = state.suspension.expect("the clock jumped");
    assert_eq!(suspension.cause, SuspensionCause::ClockJump);
    assert_eq!(suspension.since, state.now);
    let before = after(noon(), HOUR_MILLIS);
    assert_eq!(
        (suspension.before, suspension.after),
        (Some(before), state.now)
    );
    assert!(suspension.is_measured);
    assert_eq!(state.delays, veto(after(noon(), day)));
}

/// The suspension shown is acknowledged by the instance admin, and the delay then ends once its whole
/// duration has accumulated, no earlier.
#[test]
fn an_acknowledgement_shows_the_end_the_delay_then_has() {
    let core = Core::new("admin-acknowledge");
    core.start(StartDeadline::AdultVeto {
        change: ella(),
        by: ella(),
    });
    core.clocks.pass(HOUR);
    core.clocks.move_wall(48 * HOUR_MILLIS);
    let suspension = core.state().suspension.expect("the clock jumped");
    core.clocks.pass(HOUR);

    let done = core.acknowledge(suspension.id).expect("acknowledged");
    let left = ADULT_VETO_DELAY - 2 * HOUR;
    let left_millis = i64::try_from(left.as_millis()).expect("a day");
    let ends_at = after(noon(), 50 * HOUR_MILLIS + left_millis);
    let delays = Some(veto(ends_at));
    assert_eq!(done, AdminReply::ClockAcknowledged { delays });
    assert_eq!(core.acknowledged_by_the_instance_admin(), 1);
    let state = core.state();
    assert_eq!((state.suspension, state.delays), (None, veto(ends_at)));

    core.clocks.pass(left - Duration::from_millis(1));
    assert_eq!(core.state().delays, veto(ends_at), "a moment is missing");
    core.clocks.pass(Duration::from_millis(1));
    assert_eq!(core.state().now, ends_at);
    assert!(core.state().delays.is_empty(), "it is over");
}

#[test]
fn no_other_suspension_than_the_one_shown_is_acknowledged() {
    let core = Core::new("admin-another");
    assert_eq!(core.acknowledge(1), Err(AdminRefused::NotSuspended));

    core.start(StartDeadline::AdultVeto {
        change: ella(),
        by: ella(),
    });
    core.clocks.move_wall(48 * HOUR_MILLIS);
    let state = core.state();
    let shown = state.suspension.expect("the clock jumped");
    for another in [shown.id - 1, shown.id + 1, i64::MIN, i64::MAX] {
        let refused = core.acknowledge(another);
        assert_eq!(refused, Err(AdminRefused::NotSuspended), "{another}");
    }
    assert_eq!(core.state(), state);
    assert_eq!(core.acknowledged_by_the_instance_admin(), 0);

    // One that began after the operator looked is not theirs to answer for.
    core.acknowledge(shown.id).expect("acknowledged");
    core.clocks.move_wall(-48 * HOUR_MILLIS);
    let next = core.state().suspension.expect("it jumped again");
    assert_eq!(core.acknowledge(shown.id), Err(AdminRefused::NotSuspended));
    assert_eq!(core.state().suspension, Some(next));
}

/// Review L2: the same suspension lasts, and the operator vouches for the clock they saw alone.
#[test]
fn a_clock_that_moved_again_is_not_acknowledged_unseen() {
    let core = Core::new("admin-moved-again");
    core.start(StartDeadline::AdultVeto {
        change: ella(),
        by: ella(),
    });
    core.clocks.move_wall(48 * HOUR_MILLIS);
    let shown = core.state().suspension.expect("the clock jumped");
    let as_shown = AdminRequest::ClockAcknowledge {
        suspension: shown.id,
        last_doubt: shown.last_doubt,
    };
    core.clocks.pass(HOUR);
    core.clocks.move_wall(365 * 24 * HOUR_MILLIS);
    assert_eq!(core.answer(as_shown), Err(AdminRefused::DoubtedAgain));
    assert_eq!(core.acknowledged_by_the_instance_admin(), 0);
    let now = core.state().suspension.expect("it lasts");
    assert_eq!((now.id, now.since), (shown.id, shown.since));
    core.acknowledge(shown.id).expect("the clock was shown");
}

#[test]
fn nothing_is_asked_of_a_core_db_that_is_not_open() {
    let runtime = runtime();
    let writer = Writer::new();
    let (trail, _) = trail_to(runtime.handle(), &writer, Arc::default(), SPOOLING);
    let bootstrap = crate::bootstrap::tests::nowhere(&trail);
    let names = crate::bootstrap::name::tests::over(bootstrap, &trail);
    let service = AdminService::new(Arc::default(), trail, names);
    // The operator is sent to core.db, also while the audit writer is away.
    for mode in [Mode::Records, Mode::Leaves] {
        writer.set(mode);
        for request in [
            AdminRequest::Status,
            AdminRequest::BootstrapToken,
            AdminRequest::BootstrapRestart,
            AdminRequest::FindMember {
                name: "Ella".to_owned(),
            },
            AdminRequest::Unlock {
                member: ella(),
                minutes: 60,
            },
            AdminRequest::ClockState,
            AdminRequest::ClockAcknowledge {
                suspension: 1,
                last_doubt: 1,
            },
            AdminRequest::AuditLossState,
            AdminRequest::AuditLossAcknowledge { marks: vec![1] },
            AdminRequest::OpenSinkRecords {
                goes_on: true,
                records: vec![],
            },
            AdminRequest::AuditSinkDiffers {
                log: ella(),
                sequence: 1,
            },
            AdminRequest::AuditSinkHolds {
                end: end_of_a_log(4),
                first: 1,
                last: 4,
            },
            AdminRequest::AuditSinkAcknowledge {
                difference: difference(1),
            },
        ] {
            let refused = runtime.block_on(service.answer(request));
            assert_eq!(refused, Err(AdminRefused::CoreDbNotOpen), "{mode:?}");
        }
    }
}

// The audit entry of a command (Story 6.2, AC3 and AC5)

/// Story 11.6: the Core opens what it sealed, says nothing of the rest, and has one entry of it, however long the file.
#[test]
fn the_records_of_the_sink_are_opened_for_root() {
    let core = Core::new("admin-sink");
    let end = Some(end_of_a_log(4));
    let note = SinkNote {
        record: ella(),
        taken: Some(noe()),
        at: noon(),
        end,
    };
    let record = core.db().sink_seal().record(&note).expect("made");
    let mut other = record.clone();
    let last = other.last_mut().expect("bytes");
    *last ^= 1;
    let records = vec![
        ByteString(Vec::new()),
        ByteString(other),
        ByteString(record),
    ];
    let expected = AdminReply::SinkRecordsOpened {
        opened: vec![OpenedSinkRecord { number: 2, note }],
        last_taken: None,
        now: noon(),
    };
    let before = core.entries().len();
    for goes_on in [false, true, true] {
        let records = records.clone();
        let opened = core.answer(AdminRequest::OpenSinkRecords { goes_on, records });
        assert_eq!(opened.as_ref(), Ok(&expected));
    }
    assert_eq!(core.entries().len(), before + 1);
    let entries = core.entries();
    let entry = entries.last().expect("one");
    assert_eq!(entry.action.as_str(), "audit.open_sink_records");
    assert_eq!(
        (entry.tier, &entry.outcome),
        (Tier::Read, &AuditOutcome::Done)
    );
}

impl Core {
    /// Every entry but those of the commands that only show the state.
    fn entries(&self) -> Vec<AuditEntry> {
        self.writer.forget("clock.state");
        self.writer.entries()
    }

    fn owed(&self) -> usize {
        let owed = self.runtime.block_on(self.db().owed_entries());
        // That of the creation, which nothing sends here, is one.
        owed.expect("read").0.len() - 1
    }

    fn suspended(label: &str) -> (Self, Suspension) {
        let core = Self::new(label);
        core.start(StartDeadline::AdultVeto {
            change: ella(),
            by: ella(),
        });
        core.clocks.move_wall(48 * HOUR_MILLIS);
        let shown = core.state().suspension.expect("the clock jumped");
        core.writer.forget("clock.state");
        (core, shown)
    }
}

/// Each command has its entry, done or refused, with the CLI as its principal, and none stays in `core.db`.
#[test]
fn every_command_has_its_entry() {
    let (core, shown) = Core::suspended("admin-entries");
    core.state();
    let seen = core.writer.entries();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].action.as_str(), "clock.state");
    assert_eq!(
        (seen[0].tier, &seen[0].outcome),
        (Tier::Read, &AuditOutcome::Done)
    );
    let acknowledge = |suspension| AdminRequest::ClockAcknowledge {
        suspension,
        last_doubt: shown.last_doubt,
    };
    let refused = core.answer(acknowledge(shown.id + 1));
    assert_eq!(refused, Err(AdminRefused::NotSuspended));
    core.answer(acknowledge(shown.id)).expect("acknowledged");
    let entries = core.entries();
    let outcomes: Vec<_> = entries.iter().map(|entry| entry.outcome.clone()).collect();
    let not_suspended = AuditOutcome::Refused(AdminRefused::NotSuspended.code());
    assert_eq!(outcomes, [not_suspended, AuditOutcome::Done]);
    for entry in &entries {
        assert_eq!(entry.action.as_str(), "clock.acknowledge");
        assert_eq!((entry.principal, entry.member), (Principal::Cli, None));
        assert_eq!(entry.tier, Tier::HumanOnly);
    }
    assert_ne!(entries[0].parameters, entries[1].parameters);
    assert_eq!(core.owed(), 0);
}

/// D172, point 8, through the service of the socket: a CLI that leaves as soon as it asked has its command run to
/// the entry and the row of the entry removed.
#[test]
fn a_command_whose_cli_left_runs_to_its_entry() {
    let (core, shown) = Core::suspended("admin-left");
    let request = Request {
        request_id: ella(),
        call_id: None,
        body: AdminRequest::ClockAcknowledge {
            suspension: shown.id,
            last_doubt: shown.last_doubt,
        },
    };
    core.runtime.block_on(async {
        let connection = Arc::new(Connection::new(Peer::Root));
        let mut asked = std::pin::pin!(core.service.handle(&connection, request));
        let polled = std::future::poll_fn(|context| Poll::Ready(asked.as_mut().poll(context)));
        assert!(polled.await.is_pending());
    });
    let entries = core.writer.wait_for(1);
    assert_eq!(entries[0].outcome, AuditOutcome::Done);
    assert_eq!(core.acknowledged_by_the_instance_admin(), 1);
    let ended = core
        .service
        .trail
        .actions()
        .none(tokio::time::Instant::now() + LONG);
    assert!(core.runtime.block_on(ended));
    assert_eq!(core.owed(), 0);
}

/// The end of the process waits for a command whose entry the writer has not answered yet.
#[test]
fn the_end_waits_for_a_running_command() {
    let (core, _) = Core::suspended("admin-stop");
    core.writer.set(Mode::Holds);
    let (service, sent) = (core.service.clone(), core.writer.sent());
    let asked = core.runtime.spawn(async move {
        let connection = Arc::new(Connection::new(Peer::Root));
        let request = Request {
            request_id: ella(),
            call_id: None,
            body: AdminRequest::ClockState,
        };
        service.handle(&connection, request).await
    });
    core.writer.wait_sent(sent + 1);
    let trail = core.service.trail.clone();
    let end = core.runtime.spawn(async move {
        trail
            .actions()
            .none(tokio::time::Instant::now() + LONG)
            .await
    });
    std::thread::sleep(Duration::from_millis(50));
    assert!(!end.is_finished(), "the entry is not acknowledged");
    core.writer.set(Mode::Records);
    assert!(core.runtime.block_on(end).expect("ran"));
    let answer = core.runtime.block_on(asked).expect("ran");
    assert!(matches!(answer, Ok(AdminReply::ClockState(_))));
    assert_eq!(core.writer.entries().len(), 1);
}

/// Another entry under the id of a command's own is never "sent again until it is there".
#[test]
fn a_command_whose_entry_is_in_conflict_says_so() {
    let (core, shown) = Core::suspended("admin-conflict");
    core.writer.set(Mode::Refuses(AuditError::Conflict));
    let answer = core.answer(AdminRequest::ClockAcknowledge {
        suspension: shown.id,
        last_doubt: shown.last_doubt,
    });
    assert_eq!(answer, Err(AdminRefused::DoneConflict));
    assert_eq!(core.acknowledged_by_the_instance_admin(), 1);
    assert_eq!(core.owed(), 1, "it is kept");
}

/// A failure of `core.db` is no refusal, in the words of the log as for a module's file.
#[test]
fn a_command_that_failed_is_recorded_as_failed() {
    for refused in ALL_REFUSED {
        let outcome = outcome::of_command(refused);
        let expected = match refused {
            AdminRefused::CoreDbFailed
            | AdminRefused::NoAdminCode
            | AdminRefused::EventMalformed
            | AdminRefused::ReplayFailed
            | AdminRefused::ReplayNotNoted
            | AdminRefused::KillSwitchNotKept => AuditOutcome::Failed(refused.code()),
            AdminRefused::ReplayUnknown => AuditOutcome::Unknown,
            _ => AuditOutcome::Refused(refused.code()),
        };
        assert_eq!(outcome, expected);
    }
}

/// While the writer is away nothing is acknowledged, a person's own action as it is, and the refusal may be tried
/// again; the state is shown, and both have their entries once the writer is back (Story 6.3, AC3).
#[test]
fn no_command_changes_anything_while_the_audit_writer_is_away() {
    let (mut core, shown) = Core::suspended("admin-away");
    core.wait_no_longer_than(SPOOLING);
    core.writer.set(Mode::Leaves);
    let acknowledge = AdminRequest::ClockAcknowledge {
        suspension: shown.id,
        last_doubt: shown.last_doubt,
    };
    let refused = AdminRefused::NotRecorded;
    assert_eq!(core.answer(acknowledge), Err(refused));
    assert_eq!(refused.retry_class(), RetryClass::Retryable);
    core.answer(AdminRequest::ClockState).expect("shown");
    assert_eq!(core.acknowledged_by_the_instance_admin(), 0);
    assert_eq!(core.owed(), 0);
    let before = core.writer.entries().len();
    core.writer.set(Mode::Records);
    let entries = core.writer.wait_for(before + 2).split_off(before);
    let refused = AuditOutcome::Refused(refused.code());
    let outcomes: Vec<_> = entries.iter().map(|entry| entry.outcome.clone()).collect();
    assert_eq!(outcomes, [refused, AuditOutcome::Done]);
}

/// One that took effect and whose entry is not known to be recorded says so, and never that nothing changed;
/// the spool holds the entry, which is sent and recorded once.
#[test]
fn a_command_without_its_entry_says_that_it_was_done() {
    for (label, fails) in [
        ("admin-unrecorded", Mode::Refuses(AuditError::NotRecorded)),
        ("admin-unsaid", Mode::RecordsUnsaid),
    ] {
        let (mut core, shown) = Core::suspended(label);
        core.wait_no_longer_than(SPOOLING);
        // The connection is there, and the writer well, until the entry comes.
        core.runtime
            .block_on(
                core.service
                    .trail
                    .ready(Tier::HumanOnly, Standing::Ordinary),
            )
            .expect("ready");
        core.writer.set(fails);
        let answer = core.answer(AdminRequest::ClockAcknowledge {
            suspension: shown.id,
            last_doubt: shown.last_doubt,
        });
        assert_eq!(answer, Err(AdminRefused::DoneUnrecorded));
        assert_eq!(
            AdminRefused::DoneUnrecorded.retry_class(),
            RetryClass::NotRetryable
        );
        assert_eq!(core.acknowledged_by_the_instance_admin(), 1);
        assert_eq!(core.owed(), 0, "it waits in the spool, and nowhere else");
        core.writer.set(Mode::Records);
        let sending = core
            .runtime
            .spawn(core.service.trail.clone().send_core_entries());
        let entries = core.writer.wait_for(2);
        assert_eq!(entries.len(), 2, "with that of the creation: {entries:?}");
        sending.abort();
    }
}

// Story 6.4: what a check of the audit chain found

fn whole(sequence: u64) -> AuditFinding {
    AuditFinding::Whole {
        log: ella(),
        head: AuditPosition {
            sequence,
            hash: AuditHash([9; AUDIT_HASH_LEN]),
        },
    }
}

impl Core {
    fn checked(&self, finding: Option<AuditFinding>) -> Result<AdminReply, AdminRefused> {
        self.answer(AdminRequest::AuditChecked { finding })
    }

    /// What the Core says of the chain.
    fn chain(&self) -> Option<(UtcMillis, AuditCheckResult)> {
        let kept = self.runtime.block_on(self.db().audit_standing());
        let check = kept.expect("read").check;
        check.map(|row| (row.checked_at, row.result))
    }

    /// The entry and the time of what the Core holds against the log.
    fn not_as_sent(&self) -> Option<(u64, UtcMillis)> {
        let kept = self.runtime.block_on(self.db().audit_standing());
        let difference = kept.expect("read").not_as_sent;
        difference.map(|row| (row.sequence, row.found_at))
    }
}

/// AC3: the Core keeps how the chain stood, and the check has its entry with what came of it. One that could
/// not be made, or a note that does not match, has its entry, and takes nothing back.
#[test]
fn a_check_of_the_chain_is_kept_with_its_entry() {
    let core = Core::new("admin-check");
    assert_eq!(core.chain(), None);
    let failed = |code| AuditOutcome::Failed(ErrorCode::from_static(code));
    let broken = |flaw| Some(AuditFinding::Broken { sequence: 4, flaw });
    let is_broken = |flaw| AuditCheckResult::Broken { sequence: 4, flaw };
    let is_whole = AuditCheckResult::Whole {
        log: ella(),
        sequence: 7,
        hash: vec![9; AUDIT_HASH_LEN],
    };
    let AuditFinding::Whole { log, head } = whole(9) else {
        panic!("another finding")
    };
    let not_as_noted = AuditFinding::NotAsNoted { log, head };
    for (finding, outcome, kept) in [
        (Some(whole(7)), AuditOutcome::Done, is_whole.clone()),
        (
            Some(not_as_noted),
            failed("audit.note_differs"),
            is_whole.clone(),
        ),
        (None, failed("audit.not_checked"), is_whole.clone()),
        (
            broken(AuditFlaw::Hash),
            failed("audit.chain_broken"),
            is_broken(AuditFlaw::Hash),
        ),
        (
            None,
            failed("audit.not_checked"),
            is_broken(AuditFlaw::Hash),
        ),
        (
            Some(not_as_noted),
            failed("audit.note_differs"),
            is_broken(AuditFlaw::Hash),
        ),
        (
            broken(AuditFlaw::Cut),
            failed("audit.chain_changed"),
            is_broken(AuditFlaw::Cut),
        ),
        (Some(whole(7)), AuditOutcome::Done, is_whole),
        (
            broken(AuditFlaw::Gone),
            failed("audit.chain_changed"),
            is_broken(AuditFlaw::Gone),
        ),
    ] {
        let request = AdminRequest::AuditChecked { finding };
        assert_eq!(core.answer(request.clone()), Ok(AdminReply::AuditCheckKept));
        let entry = core.writer.entries().pop().expect("an entry");
        assert_eq!(entry.action.as_str(), "audit.verify");
        assert_eq!(entry.parameters, hash_of(entry.id, &request));
        assert_eq!((entry.principal, entry.tier), (Principal::Cli, Tier::Read));
        assert_eq!(entry.outcome, outcome);
        assert_eq!(core.chain(), Some((noon(), kept)));
        assert_eq!(core.owed(), 0);
    }
    assert_eq!(core.writer.entries().len(), 9);
}

/// What root was shown of the difference at entry `sequence` of the log of [`end_of_a_log`].
fn difference(sequence: u64) -> SinkDifference {
    SinkDifference {
        log: end_of_a_log(4).log,
        sequence,
        found_at: noon(),
    }
}

fn differs(sequence: u64) -> AdminRequest {
    let SinkDifference { log, sequence, .. } = difference(sequence);
    AdminRequest::AuditSinkDiffers { log, sequence }
}

/// Story 11.6: what a comparison with the sink found has its entry, and stays whatever the chain is found to be after it,
/// also when the log takes no entry now.
#[test]
fn a_check_of_the_chain_takes_no_difference_with_the_sink_back() {
    let core = Core::new("admin-sink-differs");
    let request = differs(4);
    assert_eq!(core.answer(request.clone()), Ok(AdminReply::AuditCheckKept));
    let entry = core.writer.entries().pop().expect("an entry");
    assert_eq!(entry.action.as_str(), "audit.compare_sink");
    assert_eq!(entry.parameters, hash_of(entry.id, &request));
    let failed = ErrorCode::from_static("audit.sink_differs");
    assert_eq!(entry.outcome, AuditOutcome::Failed(failed));
    assert_eq!((core.not_as_sent(), core.owed()), (Some((4, noon())), 0));

    core.clocks.pass(HOUR);
    let flaw = AuditFlaw::Hash;
    for finding in [
        Some(whole(7)),
        None,
        Some(AuditFinding::Broken { sequence: 1, flaw }),
    ] {
        assert_eq!(core.checked(finding), Ok(AdminReply::AuditCheckKept));
        assert_eq!(core.not_as_sent(), Some((4, noon())), "{finding:?}");
    }
    // The earliest of the log says from where on it is another. What is found after it adds nothing.
    let of_another_log = AdminRequest::AuditSinkDiffers {
        log: noe(),
        sequence: 1,
    };
    for later in [differs(4), differs(9), of_another_log] {
        assert_eq!(core.answer(later), Ok(AdminReply::AuditCheckKept));
        assert_eq!(core.not_as_sent(), Some((4, noon())));
    }
    core.writer.set(Mode::Refuses(AuditError::Damaged));
    assert_eq!(core.answer(differs(3)), Err(AdminRefused::DoneUnrecorded));
    let later = after(noon(), HOUR_MILLIS);
    assert_eq!(core.not_as_sent(), Some((3, later)));
}

/// Only a file that has the place again takes the difference back: neither one that ends before it nor one that begins
/// after it, nor the same place of another log.
#[test]
fn a_difference_with_the_sink_ends_with_its_place() {
    let core = Core::new("admin-sink-holds");
    assert_eq!(core.answer(differs(4)), Ok(AdminReply::AuditCheckKept));
    let end = end_of_a_log(9);
    let of_another_log = AuditReceipt { log: noe(), ..end };
    for (end, first, last, stays) in [
        (end, 1, 3, true),
        (end, 5, 9, true),
        (of_another_log, 1, 9, true),
        (end, 4, 4, false),
    ] {
        let request = AdminRequest::AuditSinkHolds { end, first, last };
        let waits = stays.then(|| difference(4));
        let answer = core.answer(request.clone());
        assert_eq!(answer, Ok(AdminReply::AuditSinkHeld { waits }));
        assert_eq!(core.not_as_sent().is_some(), stays, "{first} to {last}");
        let is_whole = AuditCheckResult::Whole {
            log: end.log,
            sequence: 9,
            hash: end.position.hash.0.to_vec(),
        };
        assert_eq!(core.chain(), Some((noon(), is_whole)));
        let entry = core.writer.entries().pop().expect("an entry");
        assert_eq!(entry.action.as_str(), "audit.compare_sink");
        assert_eq!(entry.parameters, hash_of(entry.id, &request));
        assert_eq!(entry.outcome, AuditOutcome::Done);
    }
}

/// Root sees the difference and acknowledges that one alone, with an entry.
#[test]
fn a_difference_with_the_sink_is_acknowledged_with_its_entry() {
    let core = Core::new("admin-sink-known");
    let known = |sequence| {
        let difference = difference(sequence);
        core.answer(AdminRequest::AuditSinkAcknowledge { difference })
    };
    assert_eq!(known(4), Err(AdminRefused::NothingLost));
    assert_eq!(core.answer(differs(4)), Ok(AdminReply::AuditCheckKept));
    let shown = core.answer(AdminRequest::AuditLossState);
    let state = AdminReply::AuditLossState {
        losses: Vec::new(),
        not_as_sent: Some(difference(4)),
    };
    assert_eq!(shown, Ok(state));
    assert_eq!(known(5), Err(AdminRefused::LostAgain));
    assert_eq!(core.not_as_sent(), Some((4, noon())));
    assert_eq!(known(4), Ok(AdminReply::AuditSinkAcknowledged));
    assert_eq!(core.not_as_sent(), None);
    let entry = core.writer.entries().pop().expect("an entry");
    assert_eq!(entry.action.as_str(), "audit.acknowledge");
    assert_eq!(
        (entry.tier, entry.outcome),
        (Tier::HumanOnly, AuditOutcome::Done)
    );
}

/// That the Gateway is to listen at `addresses`, and on an overlay network if it `has_overlay`.
fn listen(addresses: &[&str], has_overlay: bool, is_acknowledged: bool) -> AdminRequest {
    let addresses = addresses.iter().map(|one| one.parse().expect("an address"));
    let interface = InterfaceName::new("tailscale0").expect("a name");
    let overlay = OverlayAddress::new(interface, [100, 64, 0, 7].into());
    AdminRequest::Listen {
        exposure: Exposure {
            addresses: addresses.collect(),
            overlay: overlay.filter(|_| has_overlay),
        },
        is_acknowledged,
    }
}

impl Core {
    /// What every adult was told of where Vilicus listens.
    fn told_of_exposure(&self) -> Vec<Alert> {
        let alerts = self.runtime.block_on(self.db().alerts()).expect("read");
        let alerts = alerts.into_iter().map(|queued| queued.alert);
        let is_of_exposure = |alert: &Alert| {
            matches!(
                alert,
                Alert::EveryAdult(
                    AdultsAlert::ExposureChanging { .. }
                        | AdultsAlert::ExposureChanged { .. }
                        | AdultsAlert::ExposureUnknown { .. }
                )
            )
        };
        alerts.filter(is_of_exposure).collect()
    }

    /// How each command of its writer ended, all of them `instance.listen`.
    fn outcomes_of_listen(&self) -> Vec<AuditOutcome> {
        let entries = self.writer.entries();
        for entry in &entries {
            assert_eq!(entry.action.as_str(), "instance.listen");
            assert_eq!((entry.principal, entry.member), (Principal::Cli, None));
            assert_eq!(entry.tier, Tier::HumanOnly);
        }
        entries.into_iter().map(|entry| entry.outcome).collect()
    }
}

/// Story 11.2, AC2, AC4 and AC5: the Core looks at each address itself, whatever the CLI made of it. A refusal has its
/// entry and tells nobody.
#[test]
fn a_public_address_is_refused_until_it_is_acknowledged() {
    let core = Core::new("admin-listen-public");
    let public = [
        "198.51.100.7",
        "2001:db8::10",
        "::ffff:198.51.100.7",
        "0.0.0.0",
        "::",
        // Without its interface, and beside it: it is private on that one alone.
        "100.64.0.7",
    ];
    for address in public {
        for has_overlay in [false, true] {
            let refused = core.answer(listen(&["10.0.0.10", address], has_overlay, false));
            assert_eq!(refused, Err(AdminRefused::PublicAddress), "{address}");
        }
    }
    assert_eq!(core.told_of_exposure(), []);
    let refused = AuditOutcome::Refused(AdminRefused::PublicAddress.code());
    assert_eq!(core.outcomes_of_listen(), vec![refused; 2 * public.len()]);
    for address in public {
        core.clocks.pass(Duration::from_secs(1));
        let done = core.answer(listen(&["10.0.0.10", address], false, true));
        assert_eq!(done, Ok(AdminReply::MayListen), "{address}");
    }
    let told = core.told_of_exposure();
    assert_eq!(told.len(), public.len());
    for alert in told {
        let public = matches!(
            alert,
            Alert::EveryAdult(AdultsAlert::ExposureChanging {
                is_public: true,
                has_overlay: false,
                ..
            })
        );
        assert!(public, "{alert}");
    }
}

/// Story 11.2, AC1, AC4 and AC5: private addresses need no acknowledgement, nor does an interface. Every adult is told of
/// what opens before it does, and never that Vilicus is private from what was asked. An acknowledgement makes nothing
/// public.
#[test]
fn what_opens_is_told_before_it_does() {
    let core = Core::new("admin-listen-before");
    let private = ["127.0.0.1", "192.168.1.10", "169.254.7.7", "fd00::10"];
    let changes = [
        (&private[..], false, false),
        (&[], true, false),
        (&private[..1], true, true),
        (&[], false, false),
    ];
    let mut expected = Vec::new();
    for (addresses, has_overlay, is_acknowledged) in changes {
        core.clocks.pass(Duration::from_secs(1));
        let done = core.answer(listen(addresses, has_overlay, is_acknowledged));
        assert_eq!(done, Ok(AdminReply::MayListen));
        let changing = has_overlay.then(|| {
            Alert::from(AdultsAlert::ExposureChanging {
                is_public: false,
                has_overlay,
                at: core.clocks.read().wall,
            })
        });
        expected.extend(changing);
    }
    assert_eq!(core.told_of_exposure(), expected);
    assert_eq!(core.outcomes_of_listen(), vec![AuditOutcome::Done; 4]);
    assert_eq!(core.owed(), 0);
}

/// Story 11.2, AC4: every adult is told where Vilicus listens after each change, whether it held or not, and that nobody
/// knows it when that is so. What was refused on the host has its entry and tells nobody.
#[test]
fn every_adult_is_told_where_vilicus_listens_after_each_change() {
    let core = Core::new("admin-listen-after");
    let of = |is_public, has_overlay| {
        Some(Listening {
            is_public,
            has_overlay,
        })
    };
    let mut expected = Vec::new();
    for end in ListenEnd::ALL {
        for listening in [None, of(false, false), of(true, false), of(false, true)] {
            core.clocks.pass(Duration::from_secs(1));
            let kept = core.answer(AdminRequest::ListenEnded { end, listening });
            assert_eq!(kept, Ok(AdminReply::ListenEndKept));
            let outcome = core.outcomes_of_listen().pop().expect("one");
            let is_as_asked = end == ListenEnd::Held;
            assert_eq!(
                outcome == AuditOutcome::Done,
                is_as_asked && listening.is_some()
            );
            if end == ListenEnd::Refused {
                assert!(matches!(outcome, AuditOutcome::Refused(_)));
                continue;
            }
            let at = core.clocks.read().wall;
            let alert = listening.map_or(AdultsAlert::ExposureUnknown { at }, |listening| {
                AdultsAlert::ExposureChanged {
                    is_as_asked,
                    is_public: listening.is_public,
                    has_overlay: listening.has_overlay,
                    at,
                }
            });
            // Nobody reads "private" of an instance that is public, or that nobody could look at.
            let said = alert.to_string();
            let is_private = listening.is_some_and(|listening| !listening.is_public);
            assert_eq!(
                said.contains("private addresses alone"),
                is_private,
                "{said}"
            );
            expected.push(Alert::from(alert));
        }
    }
    assert_eq!(core.told_of_exposure(), expected);
    assert_eq!(core.owed(), 0);
}

/// AC3: a broken log takes nothing. The Core keeps what was found all the same. The entries wait in the spool
/// until a log takes them, and in `core.db` once the spool has no room for one.
#[test]
fn a_broken_log_does_not_lose_the_check_that_found_it() {
    let mut core = Core::over("admin-check-refused", Opening::patient(SMALL));
    core.wait_no_longer_than(SPOOLING);
    core.writer.set(Mode::Refuses(AuditError::Damaged));
    let flaw = AuditFlaw::Unreadable;
    // Four fifths of six have a place there.
    for (sequence, owed) in [0, 0, 0, 0, 1, 2].into_iter().enumerate() {
        let sequence = sequence as u64;
        let finding = AuditFinding::Broken { sequence, flaw };
        let answer = core.checked(Some(finding));
        assert_eq!(answer, Err(AdminRefused::DoneUnrecorded));
        let kept = AuditCheckResult::Broken { sequence, flaw };
        assert_eq!(core.chain(), Some((noon(), kept)));
        assert_eq!(core.owed(), owed, "{sequence}");
    }
    let differs = core.answer(differs(9));
    assert_eq!(differs, Err(AdminRefused::DoneUnrecorded));
    assert_eq!((core.not_as_sent(), core.owed()), (Some((9, noon())), 3));
    core.writer.set(Mode::Records);
    let sending = core
        .runtime
        .spawn(core.service.trail.clone().send_core_entries());
    let entries = core.writer.wait_for(8);
    let checks = entries
        .iter()
        .filter(|entry| entry.action.as_str() == "audit.verify");
    for (sequence, entry) in checks.clone().enumerate() {
        let sequence = sequence as u64;
        let finding = Some(AuditFinding::Broken { sequence, flaw });
        let request = AdminRequest::AuditChecked { finding };
        assert_eq!(entry.parameters, hash_of(entry.id, &request), "{sequence}");
    }
    assert_eq!(checks.count(), 6, "beside that of the creation");
    sending.abort();
}

// D178: the acknowledgement of a loss of the audit log

impl Core {
    fn lose(&self, before: u64, now: u64) {
        let real = self.writer.end();
        let short = AuditReceipt {
            log: real.log,
            ..end_of_a_log(now)
        };
        // The end that the writer has is the one known after it: a comparison finds no other loss.
        for (end, lost) in [(short, Some(before)), (real, None)] {
            let noted = self.db().note_audit_end(end, lost);
            self.runtime.block_on(noted).expect("kept");
        }
    }

    fn loss(&self) -> Option<AuditLoss> {
        match self.answer(AdminRequest::AuditLossState) {
            Ok(AdminReply::AuditLossState { mut losses, .. }) => {
                assert!(losses.len() <= 1, "{losses:?}");
                losses.pop()
            }
            other => panic!("{other:?}"),
        }
    }

    fn acknowledge_loss(&self, mark: u64) -> Result<AdminReply, AdminRefused> {
        self.answer(AdminRequest::AuditLossAcknowledge { marks: vec![mark] })
    }
}

/// Root sees both counts and when, and acknowledges that alone; each step has its entry.
#[test]
fn a_loss_is_shown_and_acknowledged_with_its_entry() {
    let core = Core::new("admin-loss");
    assert_eq!(core.loss(), None);
    let refused = core.acknowledge_loss(1);
    assert_eq!(refused, Err(AdminRefused::NothingLost));
    core.lose(9, 4);
    let shown = core.loss().expect("lost");
    core.clocks.pass(HOUR);
    core.lose(5, 4);
    let refused = core.acknowledge_loss(shown.mark ^ 1);
    assert_eq!(refused, Err(AdminRefused::LostAgain));
    let done = |is_lost_again| Ok(AdminReply::AuditLossAcknowledged { is_lost_again });
    assert_eq!(core.acknowledge_loss(shown.mark), done(true));
    let now = core.loss().expect("lost");
    for (loss, entries_before, seen_at) in
        [(&shown, 9, noon()), (&now, 5, after(noon(), HOUR_MILLIS))]
    {
        let expected = AuditLoss {
            mark: loss.mark,
            is_replaced: false,
            entries_before: Some(entries_before),
            entries_now: 4,
            times: 1,
            first_seen_at: seen_at,
            last_seen_at: seen_at,
        };
        assert_eq!(*loss, expected);
    }
    core.writer.forget("audit.loss");
    assert_eq!(core.acknowledge_loss(now.mark), done(false));
    let entries = core.writer.entries();
    let outcomes: Vec<_> = entries.iter().map(|entry| entry.outcome.clone()).collect();
    let refused = |why: AdminRefused| AuditOutcome::Refused(why.code());
    let expected = [
        refused(AdminRefused::NothingLost),
        refused(AdminRefused::LostAgain),
        AuditOutcome::Done,
        AuditOutcome::Done,
    ];
    assert_eq!(outcomes, expected);
    for entry in &entries {
        assert_eq!(entry.action.as_str(), "audit.acknowledge");
        assert_eq!((entry.principal, entry.member), (Principal::Cli, None));
        assert_eq!(entry.tier, Tier::HumanOnly);
    }
    assert_eq!(core.owed(), 0);
    assert_eq!(core.loss(), None);
    let read = core.writer.entries().pop().expect("an entry");
    assert_eq!(
        (read.action.as_str(), read.tier),
        ("audit.loss", Tier::Read)
    );
}

/// Without a record nothing is acknowledged, and one whose record is not known to be there says that it was done.
#[test]
fn a_loss_is_not_acknowledged_without_a_record() {
    let mut core = Core::new("admin-loss-away");
    core.lose(9, 4);
    let mark = core.loss().expect("lost").mark;
    core.wait_no_longer_than(SPOOLING);
    core.writer.set(Mode::Leaves);
    assert_eq!(core.acknowledge_loss(mark), Err(AdminRefused::NotRecorded));
    core.writer.set(Mode::Records);
    assert_eq!(core.loss().map(|loss| loss.mark), Some(mark));

    // This writer answers. A short wait would take it for one that is away on a busy host.
    let core = Core::new("admin-loss-unrecorded");
    core.lose(9, 4);
    let mark = core.loss().expect("lost").mark;
    core.writer.set(Mode::Refuses(AuditError::NotRecorded));
    let done = core.acknowledge_loss(mark);
    assert_eq!(done, Err(AdminRefused::DoneUnrecorded));
    core.writer.set(Mode::Records);
    assert_eq!(core.loss(), None);
}

// Story 8.2: the bootstrap token, for root

impl Core {
    fn setup(&self) -> SetupStatus {
        match self.answer(AdminRequest::Status) {
            Ok(AdminReply::Status(status)) => status,
            other => panic!("{other:?}"),
        }
    }

    fn token(&self) -> OneTimeToken {
        match self.setup() {
            SetupStatus::Pending(PendingSetup {
                token: TokenStatus::Waiting { token, .. },
                ..
            }) => token,
            other => panic!("{other:?}"),
        }
    }

    fn new_token(&self) -> Result<OneTimeToken, AdminRefused> {
        match self.answer(AdminRequest::BootstrapToken)? {
            AdminReply::BootstrapToken(PendingSetup {
                token:
                    TokenStatus::Waiting {
                        token,
                        seconds_left,
                    },
                page: None,
                name: None,
            }) => {
                assert_eq!(seconds_left, ONE_TIME_TOKEN_LIFETIME.as_secs());
                Ok(token)
            }
            other => panic!("{other:?}"),
        }
    }

    /// Opens the setup with `token`.
    fn open(&self, token: &OneTimeToken) -> Result<SessionSecret, ApiError> {
        let code = SetupCode {
            code: token.to_text(),
        };
        let opened = self.service.names.bootstrap.open(&code);
        self.runtime.block_on(opened)
    }
}

/// AC1, AC2: root reads the token that waits, and has another one made, which ends the one before and the setup that
/// was opened with it. Each command has its entry.
#[test]
fn root_reads_the_token_and_has_another_one_made() {
    let core = Core::new("admin-token");
    let first = core.token();
    assert_eq!(core.token(), first, "to read it changes nothing");
    let second = core.new_token().expect("made");
    assert_ne!(second, first);
    assert_eq!(core.token(), second);
    assert_eq!(core.open(&first), Err(ApiError::SetupCodeExpired));

    let session = core.open(&second).expect("opened");
    let since = noon();
    let in_use = SetupStatus::Pending(PendingSetup {
        token: TokenStatus::InUse { since },
        page: None,
        name: None,
    });
    assert_eq!(core.setup(), in_use);
    let bootstrap = &core.service.names.bootstrap;
    assert_eq!(bootstrap.has_the_setup(Some(&session)), Ok(true));
    core.new_token().expect("made");
    assert_eq!(bootstrap.has_the_setup(Some(&session)), Ok(false));

    core.writer.forget("instance.status");
    core.writer.forget("bootstrap.open");
    let entries = core.writer.entries();
    assert_eq!(entries.len(), 2);
    for entry in &entries {
        assert_eq!(entry.action.as_str(), "bootstrap.token");
        assert_eq!((entry.principal, entry.member), (Principal::Cli, None));
        assert_eq!(entry.tier, Tier::HumanOnly);
        assert_eq!(entry.outcome, AuditOutcome::Done);
        assert_eq!(
            entry.parameters,
            hash_of(entry.id, &AdminRequest::BootstrapToken)
        );
    }
    assert_eq!(core.owed(), 0);
}

/// AC2: without a record there is no other token, and the one that waits stays.
#[test]
fn no_token_is_made_without_a_record() {
    let mut core = Core::new("admin-token-away");
    let first = core.token();
    core.wait_no_longer_than(SPOOLING);
    core.writer.set(Mode::Leaves);
    assert_eq!(core.new_token(), Err(AdminRefused::NotRecorded));
    core.writer.set(Mode::Records);
    assert_eq!(core.token(), first);

    // The log fails once the token was made: it is said, and the token is the new one.
    let mut core = Core::new("admin-token-unrecorded");
    core.wait_no_longer_than(SPOOLING);
    let first = core.token();
    core.writer.set(Mode::Refuses(AuditError::NotRecorded));
    assert_eq!(core.new_token(), Err(AdminRefused::DoneUnrecorded));
    core.writer.set(Mode::Records);
    assert_ne!(core.token(), first);

    // The entry was in `core.db` before the token was made. The log refuses this one for good, so it is still there.
    let core = Core::new("admin-token-owed");
    core.writer.set(Mode::Refuses(AuditError::Conflict));
    assert_eq!(core.new_token(), Err(AdminRefused::DoneConflict));
    assert_eq!(core.owed(), 1);
}

/// Story 8.4, AC5: what the operator typed of the code is not in the audit log, not even as what a guess of it could be
/// compared with.
#[test]
fn the_entry_of_a_code_says_nothing_of_what_was_typed() {
    let entry_of = |groups: &[&str]| {
        let groups = groups.iter().map(|group| (*group).to_owned()).collect();
        let request = AdminRequest::FinishCopied {
            groups: RetypedGroups { groups },
        };
        audited(&request).expect("an entry").0
    };
    assert_eq!(entry_of(&["ABCDE"]), entry_of(&["FGHJK", "00000"]));
}

/// Story 9.2: nor is the name of a member that the operator typed.
#[test]
fn the_entry_of_an_enrollment_token_names_nobody() {
    let entry_of = |name: &str| {
        let request = AdminRequest::EnrollFirst(NewMember {
            name: name.to_owned(),
            ..sample::new_member()
        });
        audited(&request).expect("an entry").0
    };
    assert_eq!(entry_of("Ella"), entry_of("Noe"));
}

/// Story 9.5: nor is that of an adult who is to be added. Whose passphrase was to be typed is.
#[test]
fn the_entry_of_an_addition_says_who_adds_and_not_whom() {
    let entry_of = |by, name: &str| {
        let new = NewMember {
            name: name.to_owned(),
            ..sample::new_member()
        };
        let request = AdminRequest::AddAdult { by, new };
        audited(&request).expect("an entry").0
    };
    let other = crate::record::tests_call::noe();
    assert_eq!(entry_of(ella(), "Lou"), entry_of(ella(), "Noe"));
    assert_ne!(entry_of(ella(), "Lou"), entry_of(other, "Lou"));
}

/// Story 9.5, AC1 and AC5: a command that brings no passphrase is refused as that, whoever asks, and so is one where there
/// is no adult yet. Each has its entry.
#[test]
fn root_alone_adds_no_adult() {
    let core = Core::new("admin-add-adult");
    let add = || AdminRequest::AddAdult {
        by: ella(),
        new: sample::new_member(),
    };
    assert_eq!(core.answer(add()), Err(AdminRefused::NoSecret));
    let typed = Some(crate::keys::tests::secret_text("x"));
    let refused = core.runtime.block_on(core.service.answer_to(add(), typed));
    assert_eq!(refused, Err(AdminRefused::NoMember));
    let is_tried = |entry: &&AuditEntry| entry.action.as_str() == "member.add_adult";
    let entries = core.entries();
    let outcomes: Vec<_> = entries
        .iter()
        .filter(is_tried)
        .map(|entry| entry.outcome.clone())
        .collect();
    let refused = ["admin.no_secret", "admin.no_member"].map(outcome::refused);
    assert_eq!(outcomes, refused);
}

/// One whose administrator has a code, and signs in as the setup ends. With `is_set_up` the setup waits for the first
/// member alone.
fn with_a_code(label: &str, is_set_up: bool) -> Core {
    crate::keys::tests::key_memory();
    let core = Core::new(label);
    let hash = core.runtime.block_on(async {
        let (shown, text) = NewAdminCode::generate()
            .and_then(|new| new.show(|text| String::from_utf8(text.to_vec()).expect("ASCII")))
            .expect("shown");
        let groups: Vec<&str> = text.split('-').collect();
        let asked = shown.asked_groups().map(|group| groups[group - 1]);
        let code = shown.confirm(asked).map_err(drop).expect("copied");
        let cost = crate::unlock::current_cost().expect("a cost");
        let permit = admit_derivation(&cost, tokio::time::sleep).await;
        AdminCodeHash::of_new(permit.expect("admitted"), &cost, &code).expect("a hash")
    });
    let administrator = AdministratorRow {
        member: ella(),
        made_at: noon(),
        recovery_code: None,
        destination_at: None,
        backup_key: None,
        recovered_at: None,
        replacing_at: None,
        destination_again_at: None,
        check_passed_over_at: None,
        sign_in_due_at: None,
        sign_in_passed_over_at: None,
        unchecked_member: None,
    };
    let stored = core.db().passkeys(move |tables| {
        tables.insert_administrator(&administrator)?;
        tables.set_recovery_code(&hash.to_bytes(), noon())?;
        if is_set_up {
            tables.set_destination_confirmed(noon())?;
            tables.set_backup_key(&[7; 32], noon())?;
        } else {
            tables.set_sign_in_due(noon())?;
        }
        tables.end_bootstrap(noon())
    });
    core.runtime.block_on(stored).expect("stored");
    core
}

impl Core {
    /// Has the operator type a code that is none of this instance for `request`, and looks at its entry.
    fn is_refused_a_code(&self, request: AdminRequest, was_checked: bool) {
        let (_, other) = NewAdminCode::generate()
            .and_then(|new| new.show(<[u8]>::to_vec))
            .expect("shown");
        let other = String::from_utf8(other).expect("ASCII");
        let action = audited(&request).expect("an entry").0.action().clone();
        let typed = Some(crate::keys::tests::secret_text(&other));
        match self
            .runtime
            .block_on(self.service.answer_to(request, typed))
        {
            Ok(AdminReply::AdminCodeRefused(wrong)) => assert_eq!(wrong.was_checked, was_checked),
            other => panic!("{other:?}"),
        }
        let entries = self.entries();
        let last = entries.last().expect("an entry");
        assert_eq!(last.action, action);
        let code = if was_checked {
            "admin.wrong_code"
        } else {
            "admin.code_too_soon"
        };
        assert_eq!(last.outcome, outcome::refused(code));
    }
}

/// Story 8.5, AC4: a wrong code, and one that came too soon after it, are in the audit log as what they were.
#[test]
fn a_code_that_gives_no_token_is_recorded_as_refused() {
    let _alone = crate::keys::tests::derives_alone();
    let core = with_a_code("admin-wrong-code", false);
    // D196: the step ends by a session of theirs, and not by being asked about.
    let signed_in = core.answer(AdminRequest::FinishSignedIn);
    assert_eq!(signed_in, Ok(AdminReply::SignedIn(false)));
    let SetupStatus::Done(status) = core.setup() else {
        panic!("it has an administrator");
    };
    assert_eq!(status.open, Some(OpenStep::SignIn));
    // Story 9.2: the setup does not wait for its first member yet, and no code changes that.
    let due = core.answer(AdminRequest::MayEnrollFirst);
    assert_eq!(due, Err(AdminRefused::SetupOpen));
    let new = AdminRequest::EnrollFirst(sample::new_member());
    let typed = Some(crate::keys::tests::secret_text("x"));
    let refused = core.runtime.block_on(core.service.answer_to(new, typed));
    assert_eq!(refused, Err(AdminRefused::SetupOpen));
    for was_checked in [true, false] {
        core.is_refused_a_code(AdminRequest::Recover, was_checked);
    }
}

/// Story 9.2, AC4: every try of the code has its entry, as for a recovery, and the two commands have their tries together.
#[test]
fn a_code_that_enrolls_nobody_is_recorded_as_refused() {
    let _alone = crate::keys::tests::derives_alone();
    let core = with_a_code("admin-wrong-code-first", true);
    let due = core.answer(AdminRequest::MayEnrollFirst);
    let nothing = vilicus_proto::admin::HostEnrollment::Nothing;
    assert_eq!(due, Ok(AdminReply::FirstMemberDue(nothing)));
    let new = || AdminRequest::EnrollFirst(sample::new_member());
    core.is_refused_a_code(new(), true);
    core.is_refused_a_code(new(), false);
    core.is_refused_a_code(AdminRequest::Recover, false);
    core.clocks.pass(Duration::from_secs(1));
    core.is_refused_a_code(AdminRequest::Recover, true);
    core.is_refused_a_code(new(), false);
}

/// The end is read from `core.db` each time: another part of the Core wrote it.
#[test]
fn an_instance_that_is_set_up_has_no_token() {
    let core = Core::new("admin-token-over");
    let first = core.token();
    let end = core.db().bootstrap(|tables| tables.end_bootstrap(noon()));
    core.runtime.block_on(end).expect("ended");
    assert_eq!(core.new_token(), Err(AdminRefused::SetupDone));
    assert_eq!(core.setup(), SetupStatus::Closed);
    assert_eq!(core.open(&first), Err(ApiError::NotFound));
}
