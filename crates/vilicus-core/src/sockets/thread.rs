//! The thread that reads and closes the clients of one socket.
//!
//! A client may pass descriptors with what it sends (`SCM_RIGHTS`). The Core never takes them, but the
//! kernel closes them in the thread that reads those bytes, or that closes the connection or the
//! listening socket they wait in. When that is the last close, the thread waits as long as the sender
//! chose: a TCP connection with `SO_LINGER` waits for data its other end never takes. No check of the
//! client helps, since closing a refused one is enough.
//!
//! So no thread of the runtime reads or closes these. Each socket has a thread of its own for it, and a
//! client that makes it wait delays the clients of its own socket. A connection keeps its place until it
//! is closed, so what waits here is bounded by the places of the socket. The end of the process does not
//! wait for this thread: it holds no module file, and an exit ends such a wait. One that lasts is told
//! (`stuck`).

use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::time::Instant;

use tokio::net::UnixStream;
use tokio::sync::{OwnedSemaphorePermit, oneshot};
use vilicus_crypto::IncomingSecret;
use vilicus_proto::frame::IncomingFrame;
use vilicus_proto::secret::IncomingSecretHead;

type Job = Box<dyn FnOnce() + Send>;

/// More than a read and a close use.
const STACK: usize = 256 * 1024;

/// Runs what it is given in order, until nobody can give it anything any more.
pub(super) struct SocketThread {
    jobs: mpsc::Sender<Job>,
    began: Arc<Mutex<Option<Instant>>>,
}

impl SocketThread {
    pub(super) fn start() -> io::Result<Arc<Self>> {
        let (jobs, given) = mpsc::channel::<Job>();
        let began = Arc::default();
        std::thread::Builder::new()
            .name("vilicus-socket".to_owned())
            .stack_size(STACK)
            .spawn({
                let began = Arc::clone(&began);
                move || {
                    for job in given {
                        *lock(&began) = Some(Instant::now());
                        job();
                        *lock(&began) = None;
                    }
                }
            })?;
        Ok(Arc::new(Self { jobs, began }))
    }

    /// When the job it runs began, if it runs one.
    pub(super) fn job_began(&self) -> Option<Instant> {
        *lock(&self.began)
    }

    fn run(&self, job: impl FnOnce() + Send + 'static) {
        // The thread lives as long as `self`, so it takes the job.
        let _ = self.jobs.send(Box::new(job));
    }
}

fn lock(began: &Mutex<Option<Instant>>) -> MutexGuard<'_, Option<Instant>> {
    began.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What only the thread of its socket may close.
pub(super) struct ClosedThere<T: Send + 'static> {
    value: Option<T>,
    thread: Arc<SocketThread>,
}

impl<T: Send + 'static> ClosedThere<T> {
    pub(super) fn new(value: T, thread: Arc<SocketThread>) -> Self {
        Self {
            value: Some(value),
            thread,
        }
    }

    pub(super) fn get(&self) -> &T {
        self.value.as_ref().expect("taken by its drop only")
    }
}

impl<T: Send + 'static> Drop for ClosedThere<T> {
    fn drop(&mut self) {
        let value = self.value.take();
        self.thread.run(move || drop(value));
    }
}

/// What the bytes of a client go into.
pub(super) trait Incoming: Send + 'static {
    /// Where its next bytes go.
    fn space(&mut self) -> &mut [u8];
}

impl Incoming for IncomingFrame {
    fn space(&mut self) -> &mut [u8] {
        self.space()
    }
}

impl Incoming for IncomingSecretHead {
    fn space(&mut self) -> &mut [u8] {
        self.space()
    }
}

impl Incoming for IncomingSecret {
    fn space(&mut self) -> &mut [u8] {
        self.space()
    }
}

/// The connection of one client, with its place on the socket, which is free once it is closed.
pub(super) struct ClientStream(ClosedThere<(Arc<UnixStream>, OwnedSemaphorePermit)>);

impl ClientStream {
    pub(super) fn new(
        stream: UnixStream,
        place: OwnedSemaphorePermit,
        thread: Arc<SocketThread>,
    ) -> Self {
        Self(ClosedThere::new((Arc::new(stream), place), thread))
    }

    /// The stream, for anything but reading it.
    pub(super) fn get(&self) -> &UnixStream {
        &self.0.get().0
    }

    /// Reads into `incoming` what is there, once something is, and gives it back.
    pub(super) async fn read<I: Incoming>(&self, mut incoming: I) -> io::Result<(I, usize)> {
        loop {
            self.get().readable().await?;
            let stream = Arc::clone(&self.0.get().0);
            let (answer, read) = oneshot::channel();
            self.0.thread.run(move || {
                let count = stream.try_read(incoming.space());
                drop(stream);
                // The connection may have ended meanwhile.
                let _ = answer.send((incoming, count));
            });
            let (given_back, count) = read.await.map_err(io::Error::other)?;
            incoming = given_back;
            match count {
                Ok(count) => return Ok((incoming, count)),
                Err(error) if is_passing(&error) => {}
                Err(error) => return Err(error),
            }
        }
    }
}

pub(super) fn is_passing(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}
