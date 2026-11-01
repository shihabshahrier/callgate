//! The host's end of the sandbox protocol (docs/architecture/runtime.md,
//! "Sandbox protocol") over a worker's stdout (`R`) and stdin (`W`).

use std::fmt;
use std::io;

use callgate_proto::{
    HostMessage, Language, ProtocolError, WorkerMessage, check_ready, decode_worker_message,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Bytes asked of the reader at a time.
const READ_CHUNK: usize = 16 * 1024;

/// Why talking to a worker failed. After any error, stop the worker: the
/// channel does not resynchronise with a peer that broke the protocol.
#[derive(Debug)]
pub enum ExecError {
    /// The worker sent something the protocol does not allow.
    Protocol(ProtocolError),
    /// The worker closed its stdout between frames (it exited).
    Closed,
    /// The worker closed its stdout in the middle of a frame.
    Truncated {
        /// Bytes of the unfinished frame that had arrived.
        received: usize,
    },
    /// Reading from or writing to the worker failed.
    Io(io::Error),
}

impl fmt::Display for ExecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(error) => write!(f, "sandbox protocol: {error}"),
            Self::Closed => f.write_str("the worker closed the channel"),
            Self::Truncated { received } => write!(
                f,
                "the worker closed the channel in the middle of a frame ({received} bytes received)"
            ),
            Self::Io(error) => write!(f, "worker I/O: {error}"),
        }
    }
}

impl std::error::Error for ExecError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Protocol(error) => Some(error),
            Self::Io(error) => Some(error),
            Self::Closed | Self::Truncated { .. } => None,
        }
    }
}

impl From<ProtocolError> for ExecError {
    fn from(error: ProtocolError) -> Self {
        Self::Protocol(error)
    }
}

impl From<io::Error> for ExecError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Framed, validated messages to and from one worker.
///
/// Frames are assembled from partial reads. A frame whose header claims more
/// than the protocol allows is refused as soon as the header arrives, so the
/// buffer never holds more than one maximum-size frame.
#[derive(Debug)]
pub struct WorkerChannel<R, W> {
    reader: R,
    writer: W,
    buffer: Vec<u8>,
}

impl<R, W> WorkerChannel<R, W>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    /// Reads the worker's first message, which must be a `ready` of this
    /// protocol version, and returns the channel and the worker's engines.
    pub async fn handshake(reader: R, writer: W) -> Result<(Self, Vec<Language>), ExecError> {
        let mut channel = Self {
            reader,
            writer,
            buffer: Vec::new(),
        };
        let first = channel.recv().await?;
        check_ready(&first)?;
        let WorkerMessage::Ready { engines, .. } = first else {
            unreachable!("check_ready accepts only `ready`");
        };
        Ok((channel, engines))
    }

    /// Sends one message and flushes it.
    pub async fn send(&mut self, message: &HostMessage) -> Result<(), ExecError> {
        let frame = message.encode()?;
        self.writer.write_all(&frame).await?;
        self.writer.flush().await?;
        Ok(())
    }

    /// Receives the next message.
    pub async fn recv(&mut self) -> Result<WorkerMessage, ExecError> {
        loop {
            if let Some((message, used)) = decode_worker_message(&self.buffer)? {
                self.buffer.drain(..used);
                return Ok(message);
            }
            let start = self.buffer.len();
            self.buffer.resize(start + READ_CHUNK, 0);
            let read = self.reader.read(&mut self.buffer[start..]).await;
            let read = match read {
                Ok(read) => read,
                Err(error) => {
                    self.buffer.truncate(start);
                    return Err(error.into());
                }
            };
            self.buffer.truncate(start + read);
            if read == 0 {
                return Err(if self.buffer.is_empty() {
                    ExecError::Closed
                } else {
                    ExecError::Truncated {
                        received: self.buffer.len(),
                    }
                });
            }
        }
    }
}
