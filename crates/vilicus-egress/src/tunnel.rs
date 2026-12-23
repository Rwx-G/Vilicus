//! The bytes of a tunnel, once it is open.

use std::io;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::time::{Instant, sleep};
use vilicus_peer::thread::ClientStream;

use crate::race::{First, both, first};
use crate::stream::{Sink, read_some, write_all};

/// Read at once in each direction.
const BUFFER: usize = 16 * 1024;

/// Why a tunnel ended, for the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum End {
    /// Both sides are done.
    Closed,
    /// No byte went either way for too long.
    Idle,
}

/// When a byte last went through.
struct Activity(Mutex<Instant>);

impl Activity {
    fn touch(&self) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Instant::now();
    }

    /// Returns once nothing went through for `idle`.
    async fn ceases(&self, idle: Duration) {
        loop {
            let last = *self.0.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(left) = idle
                .checked_sub(last.elapsed())
                .filter(|left| !left.is_zero())
            else {
                return;
            };
            sleep(left).await;
        }
    }
}

/// Copies both ways until both sides closed. One that closed its own way still gets what the other
/// sends. A side that does not read counts as idle.
pub(crate) async fn relay(
    client: &ClientStream,
    upstream: &TcpStream,
    idle: Duration,
) -> io::Result<End> {
    let activity = Activity(Mutex::new(Instant::now()));
    let up = async {
        let mut buffer = vec![0; BUFFER];
        loop {
            let (filled, count) = client.read(buffer, Vec::as_mut_slice).await?;
            if count == 0 {
                return upstream.finish();
            }
            activity.touch();
            write_all(upstream, &filled[..count]).await?;
            activity.touch();
            buffer = filled;
        }
    };
    let down = async {
        let mut buffer = vec![0; BUFFER];
        loop {
            let count = read_some(upstream, &mut buffer).await?;
            if count == 0 {
                return client.get().finish();
            }
            activity.touch();
            write_all(client.get(), &buffer[..count]).await?;
            activity.touch();
        }
    };
    match first(both(up, down), activity.ceases(idle)).await {
        First::A(ended) => ended.map(|_| End::Closed),
        First::B(()) => Ok(End::Idle),
    }
}
