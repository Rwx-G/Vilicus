//! The threads that may use a database: the end of the process leaves none behind.
//!
//! Two exit handlers free what such a thread uses. That of SQLCipher frees the heap its key material is in, which a
//! thread still at work reads: a file that closes beside it crashes the process. And a thread that used SQLCipher
//! has state of OpenSSL's random generator, which a destructor frees once the thread's body has returned.
//! `OPENSSL_cleanup` frees the same state: beside such a destructor it frees it twice. So a thread whose work is
//! over is not over yet, and only a join says that it is.

use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;

use tokio::time::Instant;

use super::THREAD_STACK;
use super::progress::{InProgress, Progress};

/// The writers, the deliveries and the attempts to open `core.db`, each on a thread of its own, and the
/// jobs of the blocking pool, whose threads the runtime joins.
#[derive(Clone, Debug)]
pub(crate) struct Threads {
    /// The threads and the jobs at work.
    at_work: Progress,
    /// Every thread started and not joined.
    unjoined: Arc<Mutex<Vec<JoinHandle<()>>>>,
}

impl Threads {
    pub(crate) fn new() -> Self {
        Self {
            at_work: Progress::new(),
            unjoined: Arc::default(),
        }
    }

    /// Counts a job of the blocking pool, until what is returned is dropped.
    pub(super) fn begin_job(&self) -> InProgress {
        self.at_work.begin()
    }

    fn lock(&self) -> MutexGuard<'_, Vec<JoinHandle<()>>> {
        self.unjoined.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `work` on a new thread called `name`.
    pub(crate) fn spawn(
        &self,
        name: String,
        work: impl FnOnce() + Send + 'static,
    ) -> io::Result<()> {
        let at_work = self.at_work.begin();
        let mut unjoined = self.lock();
        // Or they would pile up, one for each file closed. Such a thread has its destructors left at most.
        for over in unjoined.extract_if(.., |thread| thread.is_finished()) {
            // A panic of its work reached the panic hook.
            let _ = over.join();
        }
        let started = std::thread::Builder::new()
            .name(name)
            .stack_size(THREAD_STACK)
            .spawn(move || {
                let _at_work = at_work;
                work();
            })?;
        unjoined.push(started);
        Ok(())
    }

    /// Waits until no thread is left and no job runs, at most until `deadline`. Nothing may start one any
    /// more but a thread or a job at work.
    pub(crate) async fn ended(&self, deadline: Instant) {
        if !self.at_work.none(deadline).await {
            return;
        }
        // A join has no bound of its own.
        let joining = self.at_work.begin();
        let unjoined = std::mem::take(&mut *self.lock());
        tokio::task::spawn_blocking(move || {
            for thread in unjoined {
                let _ = thread.join();
            }
            drop(joining);
        });
        self.at_work.none(deadline).await;
    }

    /// How many threads and jobs are left: those at work, or else the threads that are not joined.
    pub(crate) fn left(&self) -> usize {
        match self.at_work.count() {
            0 => self.lock().len(),
            at_work => at_work,
        }
    }

    /// How many threads and jobs are at work.
    #[cfg(test)]
    pub(crate) fn at_work(&self) -> usize {
        self.at_work.count()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::cell::RefCell;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::mpsc::{Receiver, Sender, channel};
    use std::time::{Duration, Instant as StdInstant};

    use tokio::runtime::Runtime;

    use super::*;
    use crate::audit::tests::LONG;

    /// What a thread that used OpenSSL has: a destructor that runs once its body has returned.
    pub(crate) struct Destructor {
        takes: Duration,
        is_over: Arc<AtomicBool>,
    }

    impl Drop for Destructor {
        fn drop(&mut self) {
            std::thread::sleep(self.takes);
            self.is_over.store(true, Ordering::SeqCst);
        }
    }

    thread_local! {
        static DESTRUCTOR: RefCell<Option<Destructor>> = const { RefCell::new(None) };
    }

    impl Destructor {
        /// One that takes `takes`, and whether it is over.
        pub(crate) fn new(takes: Duration) -> (Self, Arc<AtomicBool>) {
            let is_over = Arc::<AtomicBool>::default();
            let of_destructor = Arc::clone(&is_over);
            let destructor = Self {
                takes,
                is_over: of_destructor,
            };
            (destructor, is_over)
        }

        /// Has the calling thread run it as it ends.
        pub(crate) fn leave_to_this_thread(self) {
            DESTRUCTOR.set(Some(self));
        }
    }

    /// The threads of a test, which waits for their end as it drops this: the test harness ends the process as `main`
    /// does. Dropped after all that keeps them at work, so it is the last field, or bound before that.
    pub(crate) struct Joined(Threads);

    impl Joined {
        pub(crate) fn new() -> Self {
            Self(Threads::new())
        }

        pub(crate) fn of(threads: &Threads) -> Self {
            Self(threads.clone())
        }
    }

    impl std::ops::Deref for Joined {
        type Target = Threads;

        fn deref(&self) -> &Threads {
            &self.0
        }
    }

    impl Drop for Joined {
        fn drop(&mut self) {
            if std::thread::panicking() {
                return;
            }
            let deadline = StdInstant::now() + LONG;
            while !self.lock().iter().all(JoinHandle::is_finished) {
                assert!(StdInstant::now() < deadline, "something keeps a thread");
                std::thread::sleep(Duration::from_millis(1));
            }
            for thread in std::mem::take(&mut *self.lock()) {
                let _ = thread.join();
            }
        }
    }

    fn ended(threads: &Threads, within: Duration) {
        let runtime = Runtime::new().expect("a runtime");
        runtime.block_on(async { threads.ended(Instant::now() + within).await });
        runtime.shutdown_background();
    }

    fn at_its_work(threads: &Threads) -> (Sender<()>, Receiver<()>) {
        let (release, released) = channel();
        let (begun, has_begun) = channel();
        let work = move || {
            begun.send(()).expect("the test waits");
            let _ = released.recv();
        };
        threads.spawn("test".to_owned(), work).expect("started");
        (release, has_begun)
    }

    #[test]
    fn a_thread_is_left_until_its_destructors_ended() {
        let threads = Threads::new();
        let (destructor, is_over) = Destructor::new(Duration::from_millis(200));
        let work = move || destructor.leave_to_this_thread();
        threads.spawn("test".to_owned(), work).expect("started");
        ended(&threads, LONG);
        assert!(is_over.load(Ordering::SeqCst));
        assert_eq!(threads.left(), 0);
    }

    #[test]
    fn the_wait_for_a_destructor_is_bounded() {
        let threads = Threads::new();
        let (destructor, _) = Destructor::new(LONG);
        let work = move || destructor.leave_to_this_thread();
        threads.spawn("test".to_owned(), work).expect("started");
        let asked = StdInstant::now();
        ended(&threads, Duration::from_millis(200));
        assert!(asked.elapsed() < LONG / 2);
        assert_eq!(threads.left(), 1);
    }

    /// Its work ends after the wait: nobody joins it any more.
    #[test]
    fn a_thread_that_nobody_joined_is_left() {
        let threads = Threads::new();
        let (release, has_begun) = at_its_work(&threads);
        has_begun.recv().expect("begun");
        ended(&threads, Duration::from_millis(1));
        assert_eq!(threads.left(), 1, "at work");
        drop(release);
        while threads.at_work() > 0 {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(threads.left(), 1, "not joined");
        ended(&threads, LONG);
        assert_eq!(threads.left(), 0);
    }

    #[test]
    fn the_threads_that_ended_do_not_pile_up() {
        let threads = Threads::new();
        for _ in 0..3 {
            let (release, _) = at_its_work(&threads);
            drop(release);
            while !threads.lock().iter().all(JoinHandle::is_finished) {
                std::thread::sleep(Duration::from_millis(1));
            }
        }
        assert_eq!(threads.lock().len(), 1);
    }
}
