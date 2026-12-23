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
//! wait for this thread: it holds no module file, and an exit ends such a wait.

use std::io;
use std::sync::{Arc, mpsc};

use tokio::net::UnixStream;
use tokio::sync::{OwnedSemaphorePermit, oneshot};
use vilicus_proto::frame::IncomingFrame;

type Job = Box<dyn FnOnce() + Send>;

/// More than a read and a close use.
const STACK: usize = 256 * 1024;

/// Runs what it is given in order, until nobody can give it anything any more.
pub(super) struct SocketThread(mpsc::Sender<Job>);

impl SocketThread {
    pub(super) fn start() -> io::Result<Arc<Self>> {
        let (jobs, given) = mpsc::channel::<Job>();
        std::thread::Builder::new()
            .name("vilicus-socket".to_owned())
            .stack_size(STACK)
            .spawn(move || given.into_iter().for_each(|job| job()))?;
        Ok(Arc::new(Self(jobs)))
    }

    fn run(&self, job: impl FnOnce() + Send + 'static) {
        // The thread lives as long as `self`, so it takes the job.
        let _ = self.0.send(Box::new(job));
    }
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

    /// Reads into `frame` what is there, once something is, and gives it back.
    pub(super) async fn read(
        &self,
        mut frame: IncomingFrame,
    ) -> io::Result<(IncomingFrame, usize)> {
        loop {
            self.get().readable().await?;
            let stream = Arc::clone(&self.0.get().0);
            let (answer, read) = oneshot::channel();
            self.0.thread.run(move || {
                let count = stream.try_read(frame.space());
                drop(stream);
                // The connection may have ended meanwhile.
                let _ = answer.send((frame, count));
            });
            let (given_back, count) = read.await.map_err(io::Error::other)?;
            frame = given_back;
            match count {
                Ok(count) => return Ok((frame, count)),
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
