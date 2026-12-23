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
//! wait for this thread: it holds no module file, and an exit ends such a wait. One that lasts is told
//! (`stuck`).

use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::time::Instant;

use tokio::net::UnixStream;
use tokio::sync::{OwnedSemaphorePermit, oneshot};

type Job = Box<dyn FnOnce() + Send>;

/// More than a read and a close use.
const STACK: usize = 256 * 1024;

/// The thread of one socket. Runs what it is given in order, until nobody can give it anything any more.
pub struct SocketThread {
    jobs: mpsc::Sender<Job>,
    began: Arc<Mutex<Option<Instant>>>,
}

impl SocketThread {
    /// Starts the thread.
    pub fn start() -> io::Result<Arc<Self>> {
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
    pub fn job_began(&self) -> Option<Instant> {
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

    /// Reads into the `space` of `buffer` what is there, once something is, and gives the buffer back
    /// with how many bytes came: none at the end of the stream.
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
