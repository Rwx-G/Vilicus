//! The frames of one verified connection, read and written within the bounds of its socket (AD-12).

use std::io;
use std::time::Duration;

use tokio::time::timeout;
use vilicus_peer::thread::{ClientStream, is_passing};
use vilicus_proto::frame::{self, IncomingFrame};
use vilicus_proto::{FrameError, SocketKind};

use super::Limits;
use super::refusal::Refusal;

/// The stream of a connection, as the frames it carries.
pub(super) struct Frames {
    stream: ClientStream,
    kind: SocketKind,
    limits: Limits,
    /// How long a client may stay silent between two frames, where nothing else ends it.
    idle: Option<Duration>,
}

impl Frames {
    pub(super) fn new(
        stream: ClientStream,
        kind: SocketKind,
        limits: Limits,
        idle: Option<Duration>,
    ) -> Self {
        Self {
            stream,
            kind,
            limits,
            idle,
        }
    }

    pub(super) fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Reads the next frame; `None` when the peer left between two. It waits for a first byte as long as
    /// the peer's process lives or, where no process is watched, within a bound, and for the rest
    /// within another.
    pub(super) async fn next(&self) -> Result<Option<Vec<u8>>, Refusal> {
        let begins = self.read_some(IncomingFrame::new(self.kind));
        let begun = match self.idle {
            Some(idle) => timeout(idle, begins).await.map_err(|_| Refusal::Idle)?,
            None => begins.await,
        };
        let Some(mut frame) = begun? else {
            return Ok(None);
        };
        let rest = async {
            while !frame.is_complete() {
                frame = self.read_some(frame).await?.ok_or(Refusal::Io)?;
            }
            Ok(frame.into_message())
        };
        timeout(self.limits.frame, rest)
            .await
            .map_err(|_| Refusal::FrameTimeout)?
            .map(Some)
    }

    /// Reads what is there into `frame`, once something is. `None` at the end of the stream.
    async fn read_some(&self, frame: IncomingFrame) -> Result<Option<IncomingFrame>, Refusal> {
        let Some((mut frame, count)) = self.read_more(frame, IncomingFrame::space).await? else {
            return Ok(None);
        };
        frame.advance(count).map_err(|error| match error {
            FrameError::TooLarge { .. } => Refusal::FrameTooLarge,
            _ => Refusal::Io,
        })?;
        Ok(Some(frame))
    }

    /// Reads what is there into the `space` of `incoming`, once something is, and says how much. `None` at
    /// the end of the stream.
    pub(super) async fn read_more<I: Send + 'static>(
        &self,
        incoming: I,
        space: fn(&mut I) -> &mut [u8],
    ) -> Result<Option<(I, usize)>, Refusal> {
        match self.stream.read(incoming, space).await {
            Ok((_, 0)) => Ok(None),
            Ok(read) => Ok(Some(read)),
            // A peer that left with something of the Core's unread.
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => Ok(None),
            Err(_) => Err(Refusal::Io),
        }
    }

    /// Writes `message` as a frame, within a bound: the peer must read.
    pub(super) async fn write(&self, message: &[u8]) -> Result<(), Refusal> {
        let mut framed = Vec::with_capacity(frame::LENGTH_PREFIX_LEN + message.len());
        frame::write_frame(&mut framed, self.kind, message).map_err(|_| Refusal::Io)?;
        let write = async {
            let mut left = framed.as_slice();
            while !left.is_empty() {
                self.stream.get().writable().await?;
                match self.stream.get().try_write(left) {
                    Ok(count) => left = &left[count..],
                    Err(error) if is_passing(&error) => {}
                    Err(error) => return Err(error),
                }
            }
            Ok(())
        };
        timeout(self.limits.reply, write)
            .await
            .map_err(|_| Refusal::ReplyTimeout)?
            .map_err(|_: io::Error| Refusal::Io)
    }
}
