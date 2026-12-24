//! The thread that reads and closes the clients of one socket.
//!
//! A client may pass descriptors with what it sends (`SCM_RIGHTS`). The reader never takes them, but the
//! kernel closes them in the thread that reads those bytes, or that closes the connection or the
//! listening socket they wait in. When that is the last close, the thread waits as long as the sender
//! chose: a TCP connection with `SO_LINGER` waits for data its other end never takes. No check of the
//! client helps, since closing a refused one is enough.
//!
//! So no thread of the runtime reads or closes these. Each socket has a thread of its own for it, and a
//! client that makes it wait delays the clients of its own socket. A connection keeps its place until it
//! is closed, so what waits here is bounded by the places of the socket. The end of the process does not
//! wait for this thread: it holds no module file, and an exit ends such a wait. Waits that last, one long or
//! many short ones, are told by who has the socket ([`SocketThread::behind_since`]).

use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::time::{Duration, Instant};

use tokio::net::UnixStream;
use tokio::sync::{OwnedSemaphorePermit, oneshot};

type Job = Box<dyn FnOnce() + Send>;

/// More than a read and a close use.
const STACK: usize = 256 * 1024;

/// A job that waited no longer than this for its turn found a thread that keeps up. One read or close that
/// waits for nobody takes microseconds, so those of all the places of a socket take far less. `[ASSUMPTION]`.
const KEEPS_UP: Duration = Duration::from_secs(1);

/// The thread of one socket. Runs what it is given in order, until nobody can give it anything any more.
pub struct SocketThread {
    /// Each with when it was given.
    jobs: mpsc::Sender<(Instant, Job)>,
    behind: Arc<Mutex<Option<Instant>>>,
}

impl SocketThread {
    /// Starts the thread.
    pub fn start() -> io::Result<Arc<Self>> {
        let (jobs, given) = mpsc::channel::<(Instant, Job)>();
        let behind = Arc::default();
        std::thread::Builder::new()
            .name("vilicus-socket".to_owned())
            .stack_size(STACK)
            .spawn({
                let behind = Arc::clone(&behind);
                move || run_all(&given, &behind)
            })?;
        Ok(Arc::new(Self { jobs, behind }))
    }

    /// Since when it has not kept up with what it is given: `None` when it has nothing to do. A thread that is
    /// only busy keeps up. Jobs that each wait a little add up, since those behind them wait for them all.
    pub fn behind_since(&self) -> Option<Instant> {
        *lock(&self.behind)
    }

    fn run(&self, job: impl FnOnce() + Send + 'static) {
        // The thread lives as long as `self`, so it takes the job.
        let _ = self.jobs.send((Instant::now(), Box::new(job)));
    }
}

/// Runs what is `given`, and keeps in `behind` what [`SocketThread::behind_since`] tells.
fn run_all(given: &mpsc::Receiver<(Instant, Job)>, behind: &Mutex<Option<Instant>>) {
    loop {
        let next = given.try_recv().or_else(|_| {
            *lock(behind) = None;
            given.recv()
        });
        let Ok((asked, job)) = next else {
            return;
        };
        let now = Instant::now();
        let mut since = lock(behind);
        if since.is_none() || now.duration_since(asked) <= KEEPS_UP {
            *since = Some(now);
        }
        drop(since);
        job();
    }
}

fn lock(behind: &Mutex<Option<Instant>>) -> MutexGuard<'_, Option<Instant>> {
    behind.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What only the thread of its socket may close.
pub struct ClosedThere<T: Send + 'static> {
    value: Option<T>,
    thread: Arc<SocketThread>,
}

impl<T: Send + 'static> ClosedThere<T> {
    /// `value`, which `thread` closes once this is dropped.
    pub fn new(value: T, thread: Arc<SocketThread>) -> Self {
        Self {
            value: Some(value),
            thread,
        }
    }

    /// What it is, for anything but reading it.
    pub fn get(&self) -> &T {
        self.value.as_ref().expect("taken by its drop only")
    }
}

impl<T: Send + 'static> Drop for ClosedThere<T> {
    fn drop(&mut self) {
        let value = self.value.take();
        self.thread.run(move || drop(value));
    }
}

/// The connection of one client, with its place on the socket, which is free once it is closed.
pub struct ClientStream(ClosedThere<(Arc<UnixStream>, OwnedSemaphorePermit)>);

impl ClientStream {
    /// `stream`, in its `place`.
    pub fn new(stream: UnixStream, place: OwnedSemaphorePermit, thread: Arc<SocketThread>) -> Self {
        Self(ClosedThere::new((Arc::new(stream), place), thread))
    }

    /// The stream, for anything but reading it.
    pub fn get(&self) -> &UnixStream {
        &self.0.get().0
    }

    /// Returns once no [`read`](Self::read) that was given up is left on the thread. Such a one may still
    /// take what comes, and nobody gets it: whoever gave one up waits here before it asks for an answer.
    pub async fn settled(&self) -> io::Result<()> {
        let (reached, is_reached) = oneshot::channel();
        self.0.thread.run(move || {
            let _ = reached.send(());
        });
        is_reached.await.map_err(io::Error::other)
    }

    /// Reads into the `space` of `buffer` what is there, once something is, and gives the buffer back
    /// with how many bytes came: none at the end of the stream. One that is given up before it ends may
    /// take bytes with it ([`settled`](Self::settled)).
    pub async fn read<B: Send + 'static>(
        &self,
        mut buffer: B,
        space: fn(&mut B) -> &mut [u8],
    ) -> io::Result<(B, usize)> {
        loop {
            self.get().readable().await?;
            let stream = Arc::clone(&self.0.get().0);
            let (answer, read) = oneshot::channel();
            self.0.thread.run(move || {
                let count = stream.try_read(space(&mut buffer));
                drop(stream);
                // The connection may have ended meanwhile.
                let _ = answer.send((buffer, count));
            });
            let (given_back, count) = read.await.map_err(io::Error::other)?;
            buffer = given_back;
            match count {
                Ok(count) => return Ok((buffer, count)),
                Err(error) if is_passing(&error) => {}
                Err(error) => return Err(error),
            }
        }
    }
}

/// Whether `error` only says that the call has to be made again.
pub fn is_passing(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn until(what: impl Fn() -> bool) {
        while !what() {
            std::thread::yield_now();
        }
    }

    /// Each wait is short, and whoever comes after them waits for them all.
    #[test]
    fn waits_that_follow_one_another_are_one() {
        let thread = SocketThread::start().expect("started");
        assert_eq!(thread.behind_since(), None);
        let (running, runs) = mpsc::channel();
        let waits: Vec<_> = (0..3)
            .map(|_| {
                let (go_on, wait) = mpsc::channel::<()>();
                let running = running.clone();
                thread.run(move || {
                    let _ = running.send(());
                    let _ = wait.recv();
                });
                go_on
            })
            .collect();
        runs.recv().expect("the first");
        let since = thread.behind_since();
        assert!(since.is_some());
        std::thread::sleep(KEEPS_UP + Duration::from_millis(100));
        let mut waits = waits.into_iter();
        for _ in 0..2 {
            drop(waits.next());
            runs.recv().expect("the next");
            assert_eq!(thread.behind_since(), since);
        }
        drop(waits.next());
        until(|| thread.behind_since().is_none());
    }

    /// Many clients at once: there is always a next job, and none waits.
    #[test]
    fn a_thread_that_is_only_busy_keeps_up() {
        fn again(thread: &Arc<SocketThread>, end: Instant) {
            let next = Arc::clone(thread);
            thread.run(move || {
                if Instant::now() < end {
                    again(&next, end);
                }
            });
        }
        let thread = SocketThread::start().expect("started");
        let end = Instant::now() + 3 * KEEPS_UP;
        for _ in 0..64 {
            again(&thread, end);
        }
        while Instant::now() < end {
            let behind = thread.behind_since().map(|since| since.elapsed());
            assert!(behind < Some(KEEPS_UP), "{behind:?}");
            std::thread::sleep(Duration::from_millis(10));
        }
        until(|| thread.behind_since().is_none());
    }
}
