//! Story 5.6, AC6: what `vilicus clock acknowledge` asks of the Core, on clocks the test sets.

use std::sync::Arc;
use std::time::Duration;

use tokio::runtime::Runtime;
use vilicus_types::{ADULT_VETO_DELAY, DeadlineKind, SuspensionCause, UtcMillis};

use super::*;
use crate::alert::{AdultsAlert, Alert, Alerts};
use crate::clock::Clocks;
use crate::clock::testing::SetClocks;
use crate::core_db::tests::{new_paths, utc};
use crate::core_db::{BesideNewCoreDb, create};
use crate::deadlines::StartDeadline;
use crate::record::tests::noon;
use crate::record::tests_call::ella;

const HOUR: Duration = Duration::from_secs(60 * 60);
const HOUR_MILLIS: i64 = 60 * 60 * 1000;

/// The service of a Core whose clocks move as the test says.
struct Core {
    runtime: Runtime,
    clocks: Arc<SetClocks>,
    service: AdminService,
}

impl Core {
    fn new(label: &str) -> Self {
        let paths = new_paths(label);
        let clocks = Arc::new(SetClocks::at(noon()));
        create(&paths, &utc(), BesideNewCoreDb::NewWrappers, &*clocks).expect("created");
        let core_db = Arc::new(Opening::default());
        let on: Arc<dyn Clocks> = Arc::<SetClocks>::clone(&clocks);
        core_db
            .open(&paths, on, &Arc::new(Alerts::default()), ())
            .expect("opened");
        Self {
            runtime: tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .expect("runtime"),
            clocks,
            service: AdminService::new(core_db),
        }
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

    core.start(StartDeadline::AdultVeto { change: ella() });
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
    assert_eq!(state.delays, veto(after(noon(), day)));
}

/// The suspension shown is acknowledged by the instance admin, and the delay then ends once its whole
/// duration has accumulated, no earlier.
#[test]
fn an_acknowledgement_shows_the_end_the_delay_then_has() {
    let core = Core::new("admin-acknowledge");
    core.start(StartDeadline::AdultVeto { change: ella() });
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

    core.start(StartDeadline::AdultVeto { change: ella() });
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
    core.start(StartDeadline::AdultVeto { change: ella() });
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
    let service = AdminService::new(Arc::default());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("runtime");
    let refused = runtime.block_on(service.answer(AdminRequest::ClockState));
    assert_eq!(refused, Err(AdminRefused::CoreDbNotOpen));
}
