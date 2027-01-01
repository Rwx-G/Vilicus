//! Story 7.8: what a page is told that changed (AC2), that a stream is nothing its member does, and when it is over.

use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Wake;

use vilicus_proto::changes::{HeldStream, MAX_CHANGED_RECORDS, MAX_STREAMS, StreamId, StreamNews};
use vilicus_proto::client::{BY_ITSELF, Changed, ChangedRecord};
use vilicus_types::{SESSION_LIFETIME, SESSION_PROOF};

use super::requests::{CLOCK, Page, RECORD, STATE, signed_in};
use super::*;
use crate::passkeys::changes::{Readers, STREAMS_OF_ONE_MEMBER, UNASKED};

const CHANGES: &str = "/api/v1/changes";
const ALERTS: &str = "/api/v1/alerts";

/// Whether whoever waits was woken.
#[derive(Default)]
struct Woken(AtomicBool);

impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// A question of the Gateway that waits.
pub(super) struct Question<'a> {
    core: &'a Core,
    answer: Pin<Box<dyn Future<Output = Vec<StreamNews>> + 'a>>,
    woken: Arc<Woken>,
}

impl Question<'_> {
    /// What it is answered now, if it is. It does not wait.
    pub(super) fn answer(&mut self) -> Option<Vec<StreamNews>> {
        let _runtime = self.core.runtime.enter();
        let waker = Waker::from(Arc::clone(&self.woken));
        match self.answer.as_mut().poll(&mut Context::from_waker(&waker)) {
            Poll::Ready(news) => Some(news),
            Poll::Pending => None,
        }
    }

    pub(super) fn is_woken(&self) -> bool {
        self.woken.0.load(Ordering::SeqCst)
    }
}

impl Core {
    pub(super) fn stream(&self, page: &mut Page) -> Result<StreamId, ApiError> {
        let by = self.admit(&page.get(CHANGES))?;
        let opened = self.access.open_stream(&by)?;
        assert!(opened.first.everything && opened.first.records.is_empty());
        Ok(opened.stream)
    }

    fn ask<'a>(&'a self, held: &'a [HeldStream]) -> Question<'a> {
        let _runtime = self.runtime.enter();
        Question {
            core: self,
            answer: Box::pin(self.access.changes(held)),
            woken: Arc::default(),
        }
    }

    /// The question about `held`, which has nothing to tell yet.
    pub(super) fn wait_for_news<'a>(&'a self, held: &'a [HeldStream]) -> Question<'a> {
        let mut question = self.ask(held);
        assert_eq!(question.answer(), None);
        assert!(!question.is_woken());
        question
    }

    /// What there is to tell of `held` now.
    pub(super) fn told(&self, held: &[HeldStream]) -> Vec<StreamNews> {
        self.ask(held).answer().unwrap_or_default()
    }
}

pub(super) const fn held(stream: StreamId, told: u64) -> HeldStream {
    HeldStream { stream, told }
}

pub(super) fn is_over(news: &[StreamNews]) -> bool {
    !news.is_empty() && news.iter().all(|news| news.changed.is_none())
}

fn readers(may_read: impl Fn(Id) -> bool + Send + Sync + 'static) -> Readers {
    Arc::new(may_read)
}

fn of_ella() -> Readers {
    readers(|member| member == ella())
}

/// The news of `stream` that these records changed, and at which number of the stream.
fn news(stream: StreamId, number: u64, records: &[(Id, u64)]) -> StreamNews {
    let records = records.iter().map(|(id, version)| ChangedRecord {
        id: *id,
        version: *version,
    });
    StreamNews {
        stream,
        number,
        changed: Some(Changed {
            everything: false,
            records: records.collect(),
        }),
    }
}

pub(super) fn everything(stream: StreamId, number: u64) -> StreamNews {
    StreamNews {
        stream,
        number,
        changed: Some(Changed {
            everything: true,
            records: Vec::new(),
        }),
    }
}

/// AC2: a change is told to the members who may read it, and causes nothing for the others: neither news, nor a number
/// that goes up, nor a question that wakes.
#[test]
fn a_change_is_told_to_who_may_read_it() {
    let (core, _, mut page) = signed_in("streams-readers");
    let mut of_noe = core.page(&core.register(noe(), 2));
    let (own, other) = (
        core.stream(&mut page).expect("opened"),
        core.stream(&mut of_noe).expect("opened"),
    );
    let (first, second) = (new_id(), new_id());
    let alone = [held(other, 0)];
    let mut question = core.wait_for_news(&alone);
    core.access.announce(first, &readers(|_| false));
    assert!(!question.is_woken());
    core.access.announce(first, &of_ella());
    assert_eq!(question.answer(), None);
    drop(question);
    assert_eq!(core.told(&alone), []);

    // What came before the Gateway asked about a stream is kept for it.
    let both = [held(own, 0), held(other, 0)];
    assert_eq!(core.told(&both), [news(own, 1, &[(first, 1)])]);
    let both = [held(own, 1), held(other, 0)];
    let mut question = core.wait_for_news(&both);
    core.access.announce(second, &readers(|_| true));
    assert!(question.is_woken());
    assert_eq!(
        question.answer(),
        Some(vec![
            news(own, 2, &[(second, 2)]),
            news(other, 1, &[(second, 1)]),
        ])
    );
}

/// An answer that is lost loses nothing, and what was told is told once.
#[test]
fn what_the_gateway_had_is_not_told_again_and_what_it_had_not_is() {
    let (core, _, mut page) = signed_in("streams-told");
    let stream = core.stream(&mut page).expect("opened");
    let [first, second] = [new_id(), new_id()];
    core.access.announce(first, &of_ella());
    core.access.announce(second, &of_ella());
    // Each record once, with its last number.
    core.access.announce(first, &of_ella());
    let expected = [news(stream, 3, &[(second, 2), (first, 3)])];
    for _ in 0..2 {
        assert_eq!(core.told(&[held(stream, 0)]), expected);
    }
    assert_eq!(
        core.told(&[held(stream, 2)]),
        [news(stream, 3, &[(first, 3)])]
    );
    assert_eq!(core.told(&[held(stream, 3)]), []);
    assert_eq!(core.told(&[held(stream, 0)]), [], "it is forgotten");
}

/// More than a notice has room for is all.
#[test]
fn too_many_changes_are_everything() {
    let (core, _, mut page) = signed_in("streams-many");
    let stream = core.stream(&mut page).expect("opened");
    let count = u64::try_from(MAX_CHANGED_RECORDS).expect("small");
    for _ in 0..count {
        core.access.announce(new_id(), &of_ella());
    }
    let told = core
        .told(&[held(stream, 0)])
        .pop()
        .and_then(|news| news.changed);
    let told = told.expect("news");
    assert_eq!(
        (told.everything, told.records.len()),
        (false, MAX_CHANGED_RECORDS)
    );
    core.access.announce(new_id(), &of_ella());
    assert_eq!(
        core.told(&[held(stream, 0)]),
        [everything(stream, count + 1)]
    );
    let last = new_id();
    core.access.announce(last, &of_ella());
    let mut both = news(stream, count + 2, &[(last, count + 2)]);
    if let Some(changed) = &mut both.changed {
        changed.everything = true;
    }
    assert_eq!(core.told(&[held(stream, 0)]), [both]);
    let after = [held(stream, count + 1)];
    assert_eq!(
        core.told(&after),
        [news(stream, count + 2, &[(last, count + 2)])]
    );
}

/// Who may read a record is asked again as it is told.
#[test]
fn a_right_that_is_lost_is_told_nothing_more() {
    let (core, _, mut page) = signed_in("streams-rights");
    let stream = core.stream(&mut page).expect("opened");
    let may_read = Arc::new(AtomicBool::new(true));
    let of_right = Arc::clone(&may_read);
    let while_allowed = readers(move |_| of_right.load(Ordering::SeqCst));
    let (lost, kept) = (new_id(), new_id());
    core.access.announce(lost, &while_allowed);
    may_read.store(false, Ordering::SeqCst);
    assert_eq!(core.told(&[held(stream, 0)]), []);
    core.access.announce(kept, &of_ella());
    core.access.announce(lost, &while_allowed);
    assert_eq!(
        core.told(&[held(stream, 0)]),
        [news(stream, 2, &[(kept, 2)])]
    );
    // Whoever changes the rights of a member has their pages read all again, and theirs alone.
    let asked = [held(stream, 2)];
    let mut question = core.wait_for_news(&asked);
    core.access.rights_changed(noe());
    assert!(!question.is_woken());
    core.access.announce(kept, &of_ella());
    core.access.rights_changed(ella());
    assert_eq!(question.answer(), Some(vec![everything(stream, 4)]));
}

/// AC1, and the ends of Story 7.8: whatever ends a session ends its stream at once, and the end is told as often as the
/// Gateway asks.
#[test]
fn a_stream_ends_with_its_session() {
    type End = fn(&Core, &SoftPasskey, &mut Page);
    let ends: [(&str, End); 6] = [
        ("logout", |core, _, page| {
            let by = core.admit(&page.logout()).expect("let in");
            core.wait(core.access.logout(&by));
        }),
        ("all of the member", |core, _, _| {
            core.access.end_sessions_of(ella());
        }),
        ("the device", |core, _, page| {
            let removed = core.wait(core.access.remove_device(ella(), page.device.id));
            assert_eq!(removed, Ok(true));
        }),
        ("another login on the device", |core, soft, page| {
            drop(core.page_on(page.device.clone(), soft));
        }),
        ("a passkey is due", |core, _, _| {
            core.access.end_proofs_for_tests();
        }),
        ("another stream of the session", |core, _, page| {
            core.stream(page).expect("opened");
        }),
    ];
    for (what, end) in ends {
        let (core, soft, mut page) = signed_in("streams-ends");
        let mut other = core.page_elsewhere(&soft);
        let asked = [held(core.stream(&mut page).expect("opened"), 0)];
        let mut question = core.wait_for_news(&asked);
        // That of another session of the member is there to end, or not.
        let _ = core.stream(&mut other).expect("opened");
        assert_eq!(question.answer(), None);
        end(&core, &soft, &mut page);
        assert!(question.is_woken(), "{what}");
        let told = question.answer().expect(what);
        assert!(is_over(&told), "{what}");
        // Nobody had that answer.
        assert!(is_over(&core.told(&asked)), "{what}");
        core.access.announce(new_id(), &of_ella());
        assert!(is_over(&core.told(&asked)), "{what}");
    }
}

/// The ends that nobody makes come by themselves, and the question that waits is answered as they do.
#[test]
fn a_stream_ends_when_the_time_of_its_session_does() {
    let soon = Duration::from_millis(300);
    for (what, left) in [
        ("nobody uses it", SESSION_IDLE),
        ("a passkey is due", SESSION_PROOF),
        ("its longest time", SESSION_LIFETIME),
    ] {
        let (core, soft, mut page) = signed_in("streams-times");
        if left == SESSION_LIFETIME {
            for _ in 0..3 {
                core.go_on(&mut page, SESSION_PROOF - SESSION_IDLE);
                let proof = core.proof_by(&mut page, &soft);
                assert_eq!(core.prove(&mut page, &proof), Ok(()));
            }
            core.go_on(&mut page, 3 * SESSION_IDLE - SESSION_IDLE / 2);
        } else if left == SESSION_PROOF {
            core.go_on(&mut page, SESSION_PROOF - SESSION_IDLE / 2);
        }
        let rest = match left {
            SESSION_IDLE => SESSION_IDLE,
            _ => SESSION_IDLE / 2,
        };
        core.clocks.pass(rest - soon);
        let asked = [held(core.stream(&mut page).expect(what), 0)];
        let begun = std::time::Instant::now();
        let question = core.wait_for_news(&asked);
        core.clocks.pass(soon);
        assert!(is_over(&core.wait(question.answer)), "{what}");
        assert!(begun.elapsed() < Duration::from_secs(10), "{what}");
    }
}

/// Of several streams, the one whose session ends first has the question answered.
#[test]
fn the_first_end_of_several_is_told_as_it_comes() {
    let soon = Duration::from_millis(300);
    let (core, soft, mut page) = signed_in("streams-first-end");
    core.clocks.pass(SESSION_IDLE - soon);
    let ending = core.stream(&mut page).expect("opened");
    let lasting = core.stream(&mut core.page_elsewhere(&soft));
    let lasting = held(lasting.expect("opened"), 0);
    let asked = [held(ending, 0), lasting];
    let begun = std::time::Instant::now();
    let question = core.wait_for_news(&asked);
    core.clocks.pass(soon);
    let news = core.wait(question.answer);
    assert!(is_over(&news) && news.len() == 1 && news[0].stream == ending);
    assert!(begun.elapsed() < Duration::from_secs(10));
}

/// The review of Story 7.7: a passkey gives the session another id, and leaves its stream as it is.
#[test]
fn a_passkey_leaves_the_stream_as_it_is() {
    let (core, soft, mut page) = signed_in("streams-proof");
    let stream = core.stream(&mut page).expect("opened");
    let proof = core.proof_by(&mut page, &soft);
    let asked = [held(stream, 0)];
    let question = core.wait_for_news(&asked);
    assert_eq!(core.prove(&mut page, &proof), Ok(()));
    assert!(!question.is_woken());
    drop(question);
    let id = new_id();
    core.access.announce(id, &of_ella());
    assert_eq!(core.told(&asked), [news(stream, 1, &[(id, 1)])]);
}

/// AC3 with D90: neither a stream nor what a page asks by itself has a session go on, and a request of the member does.
#[test]
fn what_a_page_asks_by_itself_is_no_use_of_the_session() {
    let by_itself = |path: &str| format!("{path}?{BY_ITSELF}");
    for (path, is_use) in [
        (CHANGES.to_owned(), false),
        (by_itself(CHANGES), false),
        (by_itself(STATE), false),
        (CLOCK.to_owned(), false),
        (by_itself(CLOCK), false),
        (ALERTS.to_owned(), true),
        (by_itself(ALERTS), false),
        (format!("{ALERTS}/unseen"), false),
        (by_itself(RECORD), false),
        (RECORD.to_owned(), true),
    ] {
        let (core, _, mut page) = signed_in("streams-idle");
        core.clocks.pass(SESSION_IDLE - MOMENT);
        let by = core.admit(&page.get(&path)).expect("let in");
        if path.starts_with(CHANGES) {
            let opened = core.access.open_stream(&by).expect("opened");
            core.told(&[held(opened.stream, 0)]);
        }
        core.clocks.pass(MOMENT);
        let answer = core.admit(&page.get(STATE)).map(drop);
        let expected = if is_use {
            Ok(())
        } else {
            Err(ApiError::SessionEnded)
        };
        assert_eq!(answer, expected, "{path}");
    }
}

/// The mark is part of what is signed: nobody on the way adds it to a request of the member, or takes it off one of
/// the page.
#[test]
fn the_mark_is_signed() {
    let (core, _, mut page) = signed_in("streams-mark");
    let marked = format!("{RECORD}?{BY_ITSELF}");
    for (signed_path, sent_path) in [(&*marked, RECORD), (RECORD, &*marked)] {
        let mut request = page.get(signed_path);
        request.path = sent_path.as_bytes().to_vec();
        let answer = core.admit(&request).map(drop);
        assert_eq!(answer, Err(ApiError::RequestRefused), "{sent_path}");
    }
}

/// One member leaves places to the others, and streams that the Gateway does not ask about hold none for long.
#[test]
fn streams_have_so_many_places() {
    let (core, soft, mut page) = signed_in("streams-places");
    let mut pages: Vec<Page> = (0..STREAMS_OF_ONE_MEMBER)
        .map(|_| core.page_elsewhere(&soft))
        .collect();
    let opened = pages
        .iter_mut()
        .map(|page| held(core.stream(page).expect("a place"), 0));
    let mut opened: Vec<HeldStream> = opened.collect();
    assert_eq!(core.stream(&mut page), Err(ApiError::Busy));
    // A page that opens its own again takes no other place.
    opened[0] = held(core.stream(&mut pages[0]).expect("its place"), 0);
    let mut of_noe = core.page(&core.register(noe(), 2));
    assert!(core.stream(&mut of_noe).is_ok());
    assert_eq!(core.told(&opened), []);
    // One that is asked about stays, however long.
    for _ in 0..3 {
        core.clocks.pass(UNASKED - MOMENT);
        assert_eq!(core.told(&opened), []);
    }
    // One is not asked about any more.
    let gone = opened.pop().expect("one");
    assert_eq!(core.told(&opened), []);
    assert!(core.stream(&mut page).is_ok());
    assert!(is_over(&core.told(&[gone])));
    // The Gateway asks about none.
    core.clocks.pass(UNASKED - MOMENT);
    assert!(core.access.state().streams.len() > 0);
    core.clocks.pass(MOMENT);
    core.access.announce(new_id(), &of_ella());
    assert_eq!(core.access.state().streams.len(), 0);

    let mut state = core.access.state();
    let session = |index: usize| {
        SessionHandle::of(&SessionSecret::from_bytes(
            [u8::try_from(index).expect("small"); vilicus_proto::session::SESSION_SECRET_LEN],
        ))
    };
    let now = Duration::from_secs(1);
    for index in 0..MAX_STREAMS {
        let opened = state.streams.open(session(index), new_id(), now);
        assert!(opened.is_ok(), "{index}");
    }
    let one_more = state.streams.open(session(MAX_STREAMS), new_id(), now);
    assert!(one_more.is_err());
}

/// The Gateway asks again when it has another stream: the question before is answered at once, with nothing.
#[test]
fn the_next_question_ends_the_one_that_waits() {
    let (core, soft, mut page) = signed_in("streams-again");
    let first = held(core.stream(&mut page).expect("opened"), 0);
    let asked = [first];
    let mut before = core.wait_for_news(&asked);
    let second = held(
        core.stream(&mut core.page_elsewhere(&soft))
            .expect("opened"),
        0,
    );
    let both = [first, second];
    let next = core.wait_for_news(&both);
    assert_eq!(before.answer(), Some(Vec::new()));
    assert!(!next.is_woken());
}

/// The end of the Core waits for no question: it is none of what is in progress.
#[test]
fn a_question_holds_nobody_up() {
    let (core, _, mut page) = signed_in("streams-stop");
    let asked = [held(core.stream(&mut page).expect("opened"), 0)];
    let _question = core.wait_for_news(&asked);
    assert_eq!(core.trail.actions().count(), 0);
}

/// Story 11.9: every page reads again once a suspension of the security delays began, changed or ended, and not for a
/// jump that changed nothing twice.
#[test]
fn every_page_is_told_of_a_clock_jump() {
    let core = Core::new("stream-clock");
    let (of_ella, of_noe) = (core.register(ella(), 1), core.register(noe(), 2));
    let mut pages = [&of_ella, &of_noe].map(|soft| core.page(soft));
    let streams = pages
        .each_mut()
        .map(|page| core.stream(page).expect("opened"));
    let db = core.core_db.get().expect("open");
    let by = noe();
    let veto = crate::deadlines::StartDeadline::AdultVeto { change: by, by };
    core.wait(db.start_deadline(veto)).expect("started");
    let holding = |told| streams.map(|stream| held(stream, told));
    // The jump and its alert may be told together or one after the other.
    let told_since = |before: u64| {
        let number = core.told(&holding(before))[0].number;
        let news = streams.map(|stream| everything(stream, number));
        assert!(number > before);
        assert_eq!(core.told(&holding(before)), news);
        drop(core.wait_for_news(&holding(number)));
        number
    };
    drop(core.wait_for_news(&holding(0)));
    let mut told = 0;
    for _ in 1..=2 {
        core.clocks.move_wall(60 * 60 * 1000);
        core.wait(db.clock_state()).expect("read");
        told = told_since(told);
    }
    let shown = core.wait(db.clock_state()).expect("read");
    let id = shown.suspension.expect("it lasts").id;
    let done = core.wait(db.acknowledge_as_adult(id, shown.last_doubt, ella(), false));
    done.expect("acknowledged");
    // Who acknowledged it is an alert, which is stored at the next look.
    core.wait(db.clock_state()).expect("read");
    told_since(told);

    // A stream that is opened after a jump begins with everything, and hears nothing of it again.
    core.clocks.move_wall(60 * 60 * 1000);
    core.wait(db.clock_state()).expect("read");
    let late = core.stream(&mut core.page(&of_ella)).expect("opened");
    drop(core.wait_for_news(&[held(late, 0)]));
}
