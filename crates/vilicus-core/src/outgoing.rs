//! A connection the Core opens to another process of Vilicus: the egress proxy, the audit writer.
//!
//! Who listens there comes from the directory of the socket, which systemd makes for one user: nobody else
//! can write in it, and the process that listens is of that user. Beyond that nothing of the other side is
//! trusted: what it answers is read within the bounds of the socket's kind, by a thread of its own
//! ([`vilicus_peer::thread`]), and every wait has an end. A connection that failed once is dropped, since
//! a late answer would be taken for the next one.

use std::fs::{self, Metadata};
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UnixStream;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use vilicus_peer::thread::{ClientStream, SocketThread, is_passing};
use vilicus_proto::frame::{self, IncomingFrame};
use vilicus_proto::message::{FIRST_VERSION, Hello, HelloReply};
use vilicus_proto::{SocketKind, Wire, wire};
use vilicus_types::{Id, UtcMillis};

use crate::process::UNIT;

const KIND: SocketKind = SocketKind::Control;

const WRITABLE_BY_OTHERS: u32 = 0o022;

/// A connection whose other end took the Core's `Hello`.
pub(crate) struct Outgoing {
    stream: ClientStream,
    /// Wait for each answer.
    answer: Duration,
    /// How many requests were sent.
    asked: u64,
}

impl Outgoing {
    /// Connects to `socket`, whose protocol is `protocol`. `thread` reads and closes the connection, which has
    /// a place of `places` until it is closed: with one place, the last one is closed before the next is made,
    /// also where whoever made it gave up.
    pub(crate) async fn connect(
        socket: &Path,
        protocol: &str,
        thread: &Arc<SocketThread>,
        places: &Arc<Semaphore>,
        answer: Duration,
    ) -> io::Result<Self> {
        let place = timeout(answer, Arc::clone(places).acquire_owned()).await?;
        let place = place.map_err(io::Error::other)?;
        let stream = timeout(answer, connect_to_owner(socket)).await??;
        let connection = Self {
            stream: ClientStream::new(stream, place, Arc::clone(thread)),
            answer,
            asked: 0,
        };
        let hello = Hello {
            protocol: protocol.to_owned(),
            versions: vec![FIRST_VERSION],
            unit: UNIT.to_owned(),
            build: env!("CARGO_PKG_VERSION").to_owned(),
        };
        match connection.exchange(&hello).await? {
            HelloReply::Accepted(FIRST_VERSION) => Ok(connection),
            _ => Err(io::Error::other("it does not speak this version")),
        }
    }

    /// The id of the next request. It is of this connection only, where nothing else asks: a count tells
    /// the answers apart.
    pub(crate) fn next_request(&mut self) -> io::Result<Id> {
        self.asked += 1;
        let mut count = [0; 10];
        count[2..].copy_from_slice(&self.asked.to_be_bytes());
        Id::new_v7(UtcMillis::UNIX_EPOCH, count).map_err(io::Error::other)
    }

    /// Sends `message`, and gives the one that comes back.
    pub(crate) async fn exchange<T: Wire>(&self, message: &impl Wire) -> io::Result<T> {
        let mut framed = Vec::new();
        frame::write_message(&mut framed, KIND, message).map_err(io::Error::other)?;
        let exchange = async {
            // The wait of `over` was given up for this, and would take the first byte of the answer.
            self.stream.settled().await?;
            self.write(&framed).await?;
            self.read().await
        };
        let answer = timeout(self.answer, exchange).await??;
        wire::decode_with_max_items(&answer, KIND.max_items()).map_err(io::Error::other)
    }

    async fn write(&self, mut left: &[u8]) -> io::Result<()> {
        while !left.is_empty() {
            self.stream.get().writable().await?;
            match self.stream.get().try_write(left) {
                Ok(count) => left = &left[count..],
                Err(error) if is_passing(&error) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    async fn read(&self) -> io::Result<Vec<u8>> {
        let mut frame = IncomingFrame::new(KIND);
        while !frame.is_complete() {
            let (read, count) = self.stream.read(frame, IncomingFrame::space).await?;
            frame = read;
            if count == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            frame.advance(count).map_err(io::Error::other)?;
        }
        Ok(frame.into_message())
    }

    /// Returns why the connection is over, as nothing is asked on it: the other end has nothing to say then.
    pub(crate) async fn over(&self) -> io::Error {
        match self.stream.read([0; 1], |byte| byte).await {
            Ok((_, 0)) => io::Error::other("it left"),
            Ok(_) => io::Error::other("it spoke unasked"),
            Err(error) => error,
        }
    }
}

/// Connects to `socket` if the user who alone can have made it is the one who listens there.
pub(crate) async fn connect_to_owner(socket: &Path) -> io::Result<UnixStream> {
    let owner = owner_of(socket)?;
    let stream = UnixStream::connect(socket).await?;
    if stream.peer_cred()?.uid() != owner {
        return Err(io::Error::other("another user listens there"));
    }
    Ok(stream)
}

/// The user who alone can have made `socket`, by its directory. Reads the memory of `/run`, never a disk.
fn owner_of(socket: &Path) -> io::Result<u32> {
    let directory = fs::symlink_metadata(socket.parent().unwrap_or(Path::new("/")))?;
    let is_private = |found: &Metadata| found.is_dir() && found.mode() & WRITABLE_BY_OTHERS == 0;
    if !is_private(&directory) || !fs::symlink_metadata(socket)?.file_type().is_socket() {
        return Err(io::Error::other("no socket that its owner alone can make"));
    }
    Ok(directory.uid())
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::task::{Context, Waker};

    use vilicus_peer::thread::ClosedThere;
    use vilicus_proto::audit::{AUDIT_PROTOCOL, AuditMessage};

    use super::*;
    use crate::audit::tests::{LONG, Writer};
    use crate::sockets::tests::runtime;

    /// Keeps the thread that drops it until the test lets it go.
    struct Holds(mpsc::Receiver<()>);

    impl Drop for Holds {
        fn drop(&mut self) {
            let _ = self.0.recv_timeout(LONG);
        }
    }

    async fn connect(
        writer: &Writer,
        thread: &Arc<SocketThread>,
        places: &Arc<Semaphore>,
    ) -> Outgoing {
        let short = Duration::from_secs(5);
        Outgoing::connect(&writer.socket, AUDIT_PROTOCOL, thread, places, short)
            .await
            .expect("connected")
    }

    /// A connection that was given up holds its place until its thread closed it, and the next is made then.
    #[test]
    fn the_last_connection_is_closed_before_the_next_is_made() {
        let (runtime, writer) = (runtime(), Writer::new());
        let thread = SocketThread::start().expect("started");
        let places = Arc::new(Semaphore::new(1));
        runtime.block_on(async {
            let last = connect(&writer, &thread, &places).await;
            let (go_on, held) = mpsc::channel();
            drop(ClosedThere::new(Holds(held), Arc::clone(&thread)));
            drop(last);
            let next = tokio::spawn({
                let (writer, thread, places) =
                    (writer.clone(), Arc::clone(&thread), Arc::clone(&places));
                async move { connect(&writer, &thread, &places).await }
            });
            tokio::time::sleep(Duration::from_millis(200)).await;
            assert_eq!(writer.connections(), (1, 1));
            go_on.send(()).expect("held");
            next.await.expect("connected");
            assert_eq!(writer.connections().1, 2);
        });
    }

    /// The wait for the end of an idle connection is given up when something is asked. It then takes nothing
    /// of the answer, however late its thread comes to it.
    #[test]
    fn a_wait_that_was_given_up_takes_nothing_of_the_answer() {
        let (runtime, writer) = (runtime(), Writer::new());
        let thread = SocketThread::start().expect("started");
        runtime.block_on(async {
            let connection = connect(&writer, &thread, &Arc::new(Semaphore::new(1))).await;
            let (go_on, held) = mpsc::channel();
            drop(ClosedThere::new(Holds(held), Arc::clone(&thread)));
            {
                let mut over = std::pin::pin!(connection.over());
                let polled = over.as_mut().poll(&mut Context::from_waker(Waker::noop()));
                assert!(polled.is_pending());
            }
            std::thread::spawn(move || {
                // Time for an answer that was asked for too early.
                std::thread::sleep(Duration::from_millis(200));
                go_on.send(()).expect("held");
            });
            let answer: io::Result<AuditMessage> = connection.exchange(&AuditMessage::Ping).await;
            assert!(matches!(answer, Ok(AuditMessage::Pong)), "{answer:?}");
        });
    }
}
