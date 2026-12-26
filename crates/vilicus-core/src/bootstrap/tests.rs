//! Story 8.2: the bootstrap token and the setup it opens (AC1, AC5), and the end of the bootstrap, which nothing takes
//! back.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::time::Instant;

use tokio::runtime::Runtime;
use vilicus_proto::audit::AuditEntry;
use vilicus_types::Principal;

use super::name::NameSetup;
use super::*;
use crate::alert::Alerts;
use crate::audit::tests::{LONG, Mode, PATIENT, SPOOLING, Writer, hash_of_none, trail_to};
use crate::clock::testing::SetClocks;
use crate::core_db::tests::{new_paths, utc};
use crate::core_db::{BesideNewCoreDb, CorePaths, create, store_of};
use crate::execution::threads::tests::Joined;
use crate::passkeys::access::ENTRIES_AT_ONCE;
use crate::record::tests::noon;
use crate::sockets::tests::runtime;

pub(crate) const MOMENT: Duration = Duration::from_millis(1);

/// One of a Core without `core.db`.
pub(crate) fn nowhere(trail: &Trail) -> Bootstrap {
    let clocks = Arc::new(SetClocks::at(noon()));
    Bootstrap::new(Arc::default(), trail.clone(), PathBuf::new(), clocks)
}

/// One that is pending, with a token that waits.
pub(crate) fn pending(trail: &Trail) -> Bootstrap {
    let bootstrap = nowhere(trail);
    let mut pending = Pending::new(bootstrap.now());
    pending.wait_for(draw().expect("drawn"), bootstrap.now());
    *bootstrap.stage() = Stage::Pending(pending);
    bootstrap
}

/// What [`Bootstrap::kept`] reads.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Kept {
    Unknown,
    Nobody(usize),
    Bearer([u8; ONE_TIME_TOKEN_LEN], Duration, usize),
    Browser(
        Hash,
        UtcMillis,
        [Duration; 2],
        Option<[u8; MARK_LEN]>,
        usize,
    ),
    Ended,
}

impl Bootstrap {
    /// The same one over another `trail`. The one before is over.
    pub(crate) fn over(&self, trail: Trail) -> Self {
        let Shared {
            core_db,
            trail: _,
            data,
            clocks,
            stage: _,
        } = &*self.0;
        let (core_db, clocks) = (Arc::clone(core_db), Arc::clone(clocks));
        let other = Self::new(core_db, trail, data.clone(), clocks);
        *other.stage() = std::mem::replace(&mut *self.stage(), Stage::Unknown);
        other
    }

    /// All that a request can change here but the entries of refusals.
    pub(crate) fn kept(&self) -> Kept {
        let stage = self.stage();
        let Pending {
            holder,
            over,
            entries: _,
        } = match &*stage {
            Stage::Unknown => return Kept::Unknown,
            Stage::Ended => return Kept::Ended,
            Stage::Pending(pending) => pending,
        };
        match holder {
            Holder::Nobody => Kept::Nobody(over.len()),
            Holder::Bearer(Waiting { token, made }) => {
                Kept::Bearer(*token.as_bytes(), *made, over.len())
            }
            Holder::Browser(Session {
                secret,
                since,
                opened,
                used,
                mark,
            }) => Kept::Browser(*secret, *since, [*opened, *used], *mark, over.len()),
        }
    }
}

/// The files of an instance, and the Core that runs on them now.
pub(crate) struct Host {
    pub(crate) runtime: Runtime,
    pub(crate) clocks: Arc<SetClocks>,
    pub(crate) paths: CorePaths,
    pub(crate) writer: Writer,
    run: Option<Run>,
}

struct Run {
    names: NameSetup,
    alerts: Arc<Alerts>,
    core_db: Arc<Opening>,
    _threads: Joined,
}

impl Host {
    /// One that was just installed, whose Core runs.
    pub(crate) fn new(label: &str) -> Self {
        let paths = new_paths(&format!("bootstrap-{label}"));
        let clocks = Arc::new(SetClocks::at(noon()));
        create(&paths, &utc(), BesideNewCoreDb::NewWrappers, &*clocks).expect("created");
        let mut host = Self {
            runtime: runtime(),
            clocks,
            paths,
            writer: Writer::new(),
            run: None,
        };
        host.start();
        host
    }

    /// Starts the Core, which ended.
    fn start(&mut self) {
        let core_db = Arc::new(Opening::default());
        let (threads, alerts) = (Joined::new(), Arc::default());
        let on: Arc<dyn Clocks> = Arc::<SetClocks>::clone(&self.clocks);
        core_db
            .open(&self.paths, Arc::clone(&on), &alerts, &threads)
            .expect("opened");
        let (trail, _) = trail_to(
            self.runtime.handle(),
            &self.writer,
            Arc::clone(&core_db),
            PATIENT,
        );
        let data = self.paths.data.clone();
        let bootstrap = Bootstrap::new(Arc::clone(&core_db), trail.clone(), data, on);
        let names = name::tests::over(bootstrap, &trail);
        self.wait(names.bootstrap.look()).expect("it can be read");
        self.wait(names.settle()).expect("it can be read");
        self.run = Some(Run {
            names,
            alerts,
            core_db,
            _threads: threads,
        });
    }

    /// Ends the Core, does `meanwhile`, and starts it.
    pub(crate) fn restart(&mut self, meanwhile: impl FnOnce(&CorePaths)) {
        self.stop();
        meanwhile(&self.paths);
        self.start();
    }

    fn stop(&mut self) {
        let run = self.run.take().expect("it runs");
        run.core_db.stop();
        // Which waits for the thread that has the file.
        drop(run);
        // The way to the audit writer had the lock of the data as well, and gives it back a little later.
        let data = fs::File::open(&self.paths.data).expect("there");
        let deadline = Instant::now() + LONG;
        while data.try_lock().is_err() {
            assert!(Instant::now() < deadline, "something keeps the data");
            self.runtime
                .block_on(async { tokio::time::sleep(MOMENT).await });
        }
    }

    pub(crate) fn wait<T>(&self, work: impl Future<Output = T>) -> T {
        self.runtime.block_on(work)
    }

    pub(crate) fn names(&self) -> &NameSetup {
        &self.run.as_ref().expect("it runs").names
    }

    pub(crate) fn alerts(&self) -> &Arc<Alerts> {
        &self.run.as_ref().expect("it runs").alerts
    }

    pub(crate) fn bootstrap(&self) -> &Bootstrap {
        &self.names().bootstrap
    }

    /// Has its trail give up soon when the audit writer is away.
    pub(crate) fn wait_no_longer(&mut self) {
        let run = self.run.as_mut().expect("it runs");
        let core_db = Arc::clone(&run.core_db);
        let (trail, _) = trail_to(self.runtime.handle(), &self.writer, core_db, SPOOLING);
        run.names = name::tests::over(run.names.bootstrap.over(trail.clone()), &trail);
    }

    /// How many entries `core.db` has that the audit log is not known to have.
    pub(crate) fn owed(&self) -> usize {
        let core_db = self.run.as_ref().expect("it runs").core_db.get();
        let owed = self.wait(core_db.expect("open").owed_entries());
        owed.expect("read").0.len()
    }

    /// The text of the token that waits.
    pub(crate) fn token(&self) -> String {
        match self.bootstrap().status() {
            Ok(Some(TokenStatus::Waiting { token, .. })) => token.to_text(),
            other => panic!("{other:?}"),
        }
    }

    fn wait_for(&self, token: OneTimeToken) -> Result<(), NoToken> {
        self.runtime.block_on(self.bootstrap().wait_for(token))
    }

    pub(crate) fn renew(&self) -> String {
        let token = draw().expect("drawn");
        self.wait_for(token).expect("pending");
        self.token()
    }

    pub(crate) fn open(&self, code: &str) -> Result<SessionSecret, ApiError> {
        let code = SetupCode {
            code: code.to_owned(),
        };
        self.runtime.block_on(self.bootstrap().open(&code))
    }

    pub(crate) fn has_the_setup(&self, secret: &SessionSecret) -> bool {
        self.bootstrap().has_the_setup(Some(secret)) == Ok(true)
    }

    /// Ends the bootstrap in `core.db`, as the first passkey does.
    pub(crate) fn end_unseen(&self) {
        let end = self.bootstrap().end_in_core_db();
        self.runtime.block_on(end).expect("ended");
    }

    /// Ends the bootstrap, and has the Core see it.
    pub(crate) fn end(&self) {
        self.end_unseen();
        self.runtime
            .block_on(self.bootstrap().look())
            .expect("read");
    }

    pub(crate) fn is_closed(&self) -> bool {
        let bootstrap = self.bootstrap();
        let is_complete = bootstrap.is_complete();
        assert_eq!(
            bootstrap.instance().map(|state| state.bootstrap_complete),
            Ok(is_complete)
        );
        assert_eq!(bootstrap.has_the_setup(None).is_err(), is_complete);
        assert_eq!(bootstrap.status() == Ok(None), is_complete);
        is_complete
    }
}

pub(crate) fn is_there(paths: &CorePaths, name: &str) -> bool {
    paths.data.join(name).exists()
}

fn refused(code: ApiError) -> AuditOutcome {
    AuditOutcome::Refused(code.code())
}

/// AC1: the first start draws a token, and its log has it with what makes another one. Each start draws its own.
#[test]
fn each_start_has_its_token_in_the_log() {
    let mut host = Host::new("starts");
    let first = host.token();
    host.restart(|_| {});
    let second = host.token();
    assert_ne!(first, second);
    let lines = crate::log::captured::lines();
    for token in [&first, &second] {
        let told: Vec<_> = lines.iter().filter(|line| line.contains(token)).collect();
        assert_eq!(told.len(), 1, "{told:?}");
        assert!(told[0].contains(TOKEN_COMMAND), "{told:?}");
        assert!(told[0].contains("15 minutes"), "{told:?}");
    }
    // That of another run is one this Core never saw.
    assert_eq!(host.open(&first), Err(ApiError::SetupCodeRefused));
    // One that root has made is for the terminal of root alone.
    let third = host.renew();
    let lines = crate::log::captured::lines();
    assert!(!lines.iter().any(|line| line.contains(&third)));
}

/// AC1, AC5: the token opens the setup once, for the browser that brought it alone, and the second one with it is told
/// so.
#[test]
fn a_token_is_good_once() {
    let host = Host::new("once");
    let bootstrap = host.bootstrap();
    assert_eq!(bootstrap.has_the_setup(None), Ok(false));
    let token = host.token();
    let secret = host.open(&token.to_lowercase()).expect("opened");
    assert!(host.has_the_setup(&secret));
    assert_eq!(bootstrap.has_the_setup(None), Ok(false));
    let other = SessionSecret::from_bytes([1; SESSION_SECRET_LEN]);
    assert!(!host.has_the_setup(&other));
    let in_use = TokenStatus::InUse { since: noon() };
    assert_eq!(bootstrap.status(), Ok(Some(in_use)));

    assert_eq!(host.open(&token), Err(ApiError::SetupCodeUsed));
    assert!(host.has_the_setup(&secret), "the first keeps it");
    let entries = host.writer.wait_for(2);
    let outcomes: Vec<_> = entries.iter().map(|entry| entry.outcome.clone()).collect();
    let expected = [AuditOutcome::Done, refused(ApiError::SetupCodeUsed)];
    assert_eq!(outcomes, expected);
    for entry in &entries {
        assert_eq!(entry.action.as_str(), "bootstrap.open");
        assert_eq!((entry.principal, entry.member), (Principal::Member, None));
        assert_eq!(entry.tier, Tier::HumanOnly);
        // Nothing of what was typed.
        assert_eq!(entry.parameters, hash_of_none(entry.id));
    }
}

/// Two browsers with one token at the same moment: one has the setup, whichever it is.
#[test]
fn of_two_browsers_at_once_one_has_the_setup() {
    let host = Host::new("race");
    for _ in 0..20 {
        let code = SetupCode { code: host.renew() };
        let tries = [0; 8].map(|_| {
            let (bootstrap, code) = (host.bootstrap().clone(), code.clone());
            host.runtime
                .spawn(async move { bootstrap.open(&code).await })
        });
        let mut opened = Vec::new();
        for one in tries {
            match host.runtime.block_on(one).expect("ran") {
                Ok(secret) => opened.push(secret),
                Err(refused) => assert_eq!(refused, ApiError::SetupCodeUsed),
            }
        }
        assert_eq!(opened.len(), 1);
        assert!(host.has_the_setup(&opened[0]));
    }
}

/// AC1, AC5: a token lasts its time and no moment more, and the setup it opened its own.
#[test]
fn a_token_and_its_setup_end_with_their_time() {
    let host = Host::new("time");
    let token = host.token();
    host.clocks.pass(ONE_TIME_TOKEN_LIFETIME - MOMENT);
    assert!(matches!(
        host.bootstrap().status(),
        Ok(Some(TokenStatus::Waiting {
            seconds_left: 0,
            ..
        }))
    ));
    host.clocks.pass(MOMENT);
    assert_eq!(host.bootstrap().status(), Ok(Some(TokenStatus::None)));
    assert_eq!(host.open(&token), Err(ApiError::SetupCodeExpired));

    let token = host.renew();
    host.clocks.pass(ONE_TIME_TOKEN_LIFETIME - MOMENT);
    let secret = host.open(&token).expect("a moment is left");
    host.clocks.pass(SESSION_IDLE - MOMENT);
    assert!(host.has_the_setup(&secret));
    host.clocks.pass(MOMENT);
    assert!(!host.has_the_setup(&secret));
    assert_eq!(host.bootstrap().status(), Ok(Some(TokenStatus::None)));
    assert_eq!(host.open(&token), Err(ApiError::SetupCodeUsed));
}

/// AC5: what is wrong with a token is said to whoever has a real one, and to nobody else. The clock of the host may be
/// set meanwhile, and gives a token no more time and no less.
#[test]
fn a_refusal_says_what_is_wrong_with_a_real_token_alone() {
    let host = Host::new("wrong");
    let first = host.token();
    host.clocks.move_wall(-365 * 24 * 60 * 60 * 1000);
    let second = host.renew();
    for (code, refusal) in [
        (first.as_str(), ApiError::SetupCodeExpired),
        ("", ApiError::SetupCodeMistyped),
        (&second[1..], ApiError::SetupCodeMistyped),
        (
            &OneTimeToken::from_bytes([7; ONE_TIME_TOKEN_LEN]).to_text(),
            ApiError::SetupCodeRefused,
        ),
    ] {
        assert_eq!(host.open(code), Err(refusal), "{code}");
    }
    host.open(&second).expect("it still waits");
}

/// AC5: whoever sends wrong tokens keeps the operator from nothing, and fills neither the audit log nor the memory.
#[test]
fn wrong_tokens_shut_nobody_out() {
    let host = Host::new("flood");
    let token = host.token();
    let wrong = OneTimeToken::from_bytes([9; ONE_TIME_TOKEN_LEN]).to_text();
    for _ in 0..ENTRIES_AT_ONCE * 3 {
        assert_eq!(host.open(&wrong), Err(ApiError::SetupCodeRefused));
    }
    host.open(&token).expect("the right one is taken");
    let entries = host.writer.wait_for(ENTRIES_AT_ONCE as usize + 1);
    let is_done = |entry: &&AuditEntry| entry.outcome == AuditOutcome::Done;
    assert_eq!(entries.iter().filter(is_done).count(), 1);
    assert_eq!(entries.len(), ENTRIES_AT_ONCE as usize + 1);
    let lines = crate::log::captured::lines().concat();
    assert!(
        lines.contains("too many setup codes are refused"),
        "{lines}"
    );
    for _ in 0..3 * OVER_KNOWN {
        host.renew();
    }
    let kept = host.bootstrap().kept();
    assert!(matches!(kept, Kept::Bearer(_, _, OVER_KNOWN)), "{kept:?}");
}

/// Without a record the setup does not open, and the token is not spent.
#[test]
fn a_token_is_not_spent_without_a_record() {
    let mut host = Host::new("unrecorded");
    host.wait_no_longer();
    let token = host.token();
    host.writer.set(Mode::Leaves);
    assert_eq!(host.open(&token), Err(ApiError::NotRecorded));
    host.writer.set(Mode::Records);
    host.open(&token).expect("it still waits");
}

/// A setup that was left, for a week or by a power cut, has nobody in it, and goes on with a new token.
#[test]
fn a_setup_that_was_left_goes_on_with_a_new_token() {
    let mut host = Host::new("left");
    let token = host.token();
    let secret = host.open(&token).expect("opened");
    host.restart(|paths| assert!(!is_there(paths, ENDED_FILE)));
    assert!(!host.is_closed());
    assert!(!host.has_the_setup(&secret));
    assert_eq!(host.open(&token), Err(ApiError::SetupCodeRefused));
    host.clocks.pass(Duration::from_secs(7 * 24 * 60 * 60));
    assert_eq!(host.bootstrap().status(), Ok(Some(TokenStatus::None)));
    let token = host.renew();
    host.open(&token).expect("opened");
}

/// The end takes the setup from whoever has it, at once and for good: with the row alone, as a power cut after the
/// first passkey leaves it, or with the file alone, as a `core.db` from before does.
#[test]
fn nothing_opens_the_setup_again_once_it_ended() {
    let mut host = Host::new("ended");
    let before = host.paths.data.join("before");
    host.restart(|paths| {
        fs::copy(paths.data.join("core.db"), &before).expect("copied");
    });
    let token = host.token();
    let secret = host.open(&token).expect("opened");
    host.end();
    assert!(host.is_closed());
    assert!(!host.has_the_setup(&secret));
    assert_eq!(host.open(&token), Err(ApiError::NotFound));
    let another = draw().expect("drawn");
    assert_eq!(host.wait_for(another), Err(NoToken::Ended));
    let file = host.paths.data.join(ENDED_FILE);
    let mode = file.metadata().expect("made").permissions().mode();
    assert_eq!(mode & 0o777, 0o600);

    host.restart(|_| {});
    assert!(host.is_closed());
    host.restart(|paths| fs::remove_file(paths.data.join(ENDED_FILE)).expect("removed"));
    assert!(host.is_closed());
    assert!(is_there(&host.paths, ENDED_FILE), "made again");

    host.restart(|paths| {
        fs::copy(&before, paths.data.join("core.db")).expect("put back");
    });
    assert!(host.is_closed());
    let lines = crate::log::captured::lines().concat();
    assert!(lines.contains("stays closed to another setup"), "{lines}");
    // The row is there again.
    host.restart(|paths| fs::remove_file(paths.data.join(ENDED_FILE)).expect("removed"));
    assert!(host.is_closed());
}

/// The row in `core.db` counts before this Core looked at it again, for a token, a step of the setup and root alike.
#[test]
fn an_end_that_nobody_saw_yet_closes_the_setup() {
    let host = Host::new("unseen");
    let token = host.token();
    host.end_unseen();
    assert!(!host.bootstrap().is_complete(), "it was not looked at");
    let another = draw().expect("drawn");
    assert_eq!(host.wait_for(another), Err(NoToken::Ended));
    assert_eq!(host.open(&token), Err(ApiError::NotFound));

    let host = Host::new("unseen-step");
    let secret = host.open(&host.token()).expect("opened");
    host.end_unseen();
    let hold = host.runtime.block_on(host.bootstrap().hold(&secret));
    assert_eq!(hold.map(drop), Err(ApiError::NotFound));
}

/// The first passkey is stored, and `core.db` cannot be read right after: the setup is over all the same, and the
/// next start makes the file.
#[test]
fn the_setup_ends_although_core_db_cannot_be_read_then() {
    let mut host = Host::new("unread-end");
    let secret = host.open(&host.token()).expect("opened");
    let hold = host.runtime.block_on(host.bootstrap().hold(&secret));
    let hold = hold.expect("read").expect("it has the setup");
    host.end_unseen();
    host.run.as_ref().expect("it runs").core_db.stop();
    host.runtime.block_on(hold.ended());
    assert!(host.is_closed());
    assert!(!host.has_the_setup(&secret));
    assert!(!is_there(&host.paths, ENDED_FILE));
    drop(hold);
    host.restart(|_| {});
    assert!(host.is_closed());
    assert!(is_there(&host.paths, ENDED_FILE));
}

/// The secret of each setup is its own: that of one before opens nothing.
#[test]
fn each_setup_has_a_secret_of_its_own() {
    let host = Host::new("secrets");
    let first = host.open(&host.token()).expect("opened");
    let second = host.open(&host.renew()).expect("opened");
    assert!(first.as_bytes() != second.as_bytes());
    assert!(!host.has_the_setup(&first));
    assert!(host.has_the_setup(&second));
    let hold = |secret| host.runtime.block_on(host.bootstrap().hold(secret));
    assert!(hold(&first).expect("read").is_none());
    let held = hold(&second).expect("read").expect("it has the setup");
    assert!(held.stands());
    host.renew();
    assert!(!held.stands());
}

/// The household of a lost `core.db` has its members, so the new one is closed, by itself or by what is beside it.
#[test]
fn a_household_that_lost_its_core_db_is_not_set_up_again() {
    let mut host = Host::new("lost");
    let clocks = Arc::clone(&host.clocks);
    host.restart(|paths| {
        fs::remove_file(paths.data.join("core.db")).expect("lost");
        create(paths, &utc(), BesideNewCoreDb::ExistingWrappers, &*clocks).expect("made");
    });
    assert!(host.is_closed());
    assert!(is_there(&host.paths, ENDED_FILE));

    let mut host = Host::new("wrappers");
    host.stop();
    let mut store = store_of(&host.paths);
    fs::write(host.paths.data.join(WRAPPERS_FILE_NAME), b"a household").expect("written");
    let ended = store.transaction(|tables| has_ended(tables, &host.paths.data, noon()));
    assert!(ended.expect("read"));
    assert!(is_there(&host.paths, ENDED_FILE));
}

/// While nothing says how it stands, the instance is neither open to a setup nor told as set up.
#[test]
fn a_bootstrap_that_cannot_be_read_is_open_to_nobody() {
    let runtime = runtime();
    let writer = Writer::new();
    let (trail, _) = trail_to(runtime.handle(), &writer, Arc::default(), SPOOLING);
    let clocks = Arc::new(SetClocks::at(noon()));
    let data = crate::record::tests::scratch_dir("bootstrap-unread");
    let bootstrap = Bootstrap::new(Arc::default(), trail, data.clone(), clocks);
    let away = ApiError::StorageUnavailable;
    assert_eq!(runtime.block_on(bootstrap.look()), Err(away));
    // Before root made the instance it is known all the same.
    let not_set_up = InstanceState {
        bootstrap_complete: false,
        is_proxy_silent: None,
        is_unconfirmed: None,
    };
    assert_eq!(bootstrap.instance(), Ok(not_set_up));
    for name in ["core.db", WRAPPERS_FILE_NAME, ENDED_FILE, SETUP_ENDED_FILE] {
        fs::write(data.join(name), b"").expect("written");
        assert_eq!(bootstrap.instance(), Err(away), "{name}");
        fs::remove_file(data.join(name)).expect("removed");
    }
    assert_eq!(bootstrap.has_the_setup(None), Err(away));
    assert!(!bootstrap.is_complete());
    assert_eq!(bootstrap.status(), Err(NoToken::Unknown));
    let token = draw().expect("drawn");
    let code = SetupCode {
        code: token.to_text(),
    };
    assert_eq!(
        runtime.block_on(bootstrap.wait_for(token)),
        Err(NoToken::Unknown)
    );
    assert_eq!(runtime.block_on(bootstrap.open(&code)).map(drop), Err(away));
}
