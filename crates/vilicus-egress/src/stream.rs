//! Writing to a socket, and saying that no more comes, through a shared reference: a tunnel reads and
//! writes each of its two sockets at once.

use std::io;
use std::net::Shutdown;
use std::os::fd::AsFd;

use tokio::net::{TcpStream, UnixStream};
use vilicus_peer::thread::is_passing;

/// A socket something is written to.
pub(crate) trait Sink: Sync {
    /// Returns once something can be written.
    fn ready(&self) -> impl Future<Output = io::Result<()>> + Send;
    /// Writes what fits now.
    fn write_some(&self, bytes: &[u8]) -> io::Result<usize>;
    /// Says to the other end that no more comes.
    fn finish(&self) -> io::Result<()>;
}

impl Sink for TcpStream {
    fn ready(&self) -> impl Future<Output = io::Result<()>> + Send {
        self.writable()
    }

    fn write_some(&self, bytes: &[u8]) -> io::Result<usize> {
        self.try_write(bytes)
    }

    fn finish(&self) -> io::Result<()> {
        // The call is on the socket, whichever descriptor of it is used.
        std::net::TcpStream::from(self.as_fd().try_clone_to_owned()?).shutdown(Shutdown::Write)
    }
}

impl Sink for UnixStream {
    fn ready(&self) -> impl Future<Output = io::Result<()>> + Send {
        self.writable()
    }

    fn write_some(&self, bytes: &[u8]) -> io::Result<usize> {
        self.try_write(bytes)
    }

    fn finish(&self) -> io::Result<()> {
        std::os::unix::net::UnixStream::from(self.as_fd().try_clone_to_owned()?)
            .shutdown(Shutdown::Write)
    }
}

/// Writes all of `bytes`.
pub(crate) async fn write_all(sink: &impl Sink, mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        sink.ready().await?;
        match sink.write_some(bytes) {
            Ok(count) => bytes = &bytes[count..],
            Err(error) if is_passing(&error) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Reads what is there into `buffer`, once something is; none at the end.
pub(crate) async fn read_some(stream: &TcpStream, buffer: &mut [u8]) -> io::Result<usize> {
    loop {
        stream.readable().await?;
        match stream.try_read(buffer) {
            Err(error) if is_passing(&error) => {}
            read => return read,
        }
    }
}
