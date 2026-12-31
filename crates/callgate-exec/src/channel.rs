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
    /// A worker could not be started, or exited before it was confined and
    /// ready (the reason includes the end of its stderr).
    WorkerStart(String),
    /// A probe did not report as probes do.
    ProbeOutput(String),
    /// A probe could not tell whether the sandbox refuses its operation: a
    /// call of its own failed for a reason that says nothing about it.
    ProbeInconclusive {
        /// The probe's name.
        probe: &'static str,
        /// Whether the call was made under the sandbox. Otherwise it is one
        /// a network probe makes before the sandbox is on (#620).
        confined: bool,
        /// Which call, and what it gave.
        reason: String,
    },
    /// The pool was asked for no workers.
    EmptyPool,
    /// No worker starts: the process is ending, and its workers' scratch
    /// homes are already removed (`release_scratch`, #633). A start that
    /// meets this is not a failure of the worker or of what it runs.
    Stopping,
    /// A run asked for more memory than the pool's workers were started
    /// for (#584).
    MemoryAbovePool {
        /// The run's memory limit, in bytes.
        memory_bytes: u64,
        /// The pool's, in MiB.
        memory_mb: u64,
    },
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
            Self::WorkerStart(reason) => write!(f, "the worker did not start: {reason}"),
            Self::ProbeOutput(reason) => write!(f, "sandbox probe {reason}"),
            Self::ProbeInconclusive {
                probe,
                confined,
                reason,
            } => {
                let when = if *confined { "under the" } else { "before the" };
                write!(
                    f,
                    "sandbox probe {probe}: inconclusive {when} sandbox: {reason}"
                )
            }
            Self::EmptyPool => f.write_str("a worker pool needs at least one worker"),
            Self::Stopping => f.write_str(
                "callgate is stopping, and its workers' scratch homes are already removed",
            ),
            Self::MemoryAbovePool {
                memory_bytes,
                memory_mb,
            } => write!(
                f,
                "a run with a memory limit of {memory_bytes} bytes, more than the {memory_mb} MiB \
                 the pool's workers were started for"
            ),
        }
    }
}

impl ExecError {
    /// Whether this is [`ExecError::Stopping`]: no worker starts because
    /// the process is ending (#633). Every site that tells this refusal
    /// apart asks here, never the error's text.
    #[must_use]
    pub fn is_stopping(&self) -> bool {
        matches!(self, Self::Stopping)
    }
}

impl std::error::Error for ExecError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Protocol(error) => Some(error),
            Self::Io(error) => Some(error),
            Self::Closed
            | Self::Truncated { .. }
            | Self::WorkerStart(_)
            | Self::ProbeOutput(_)
            | Self::ProbeInconclusive { .. }
            | Self::EmptyPool
            | Self::Stopping
            | Self::MemoryAbovePool { .. } => None,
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
///
/// [`recv`](Self::recv) is cancel-safe: if its future is dropped (in a
/// `select!` or a timeout), no byte that arrived is lost and none is invented,
/// so the next `recv` continues the same stream.
#[derive(Debug)]
pub struct WorkerChannel<R, W> {
    reader: R,
    writer: W,
    /// Bytes received and not yet decoded.
    buffer: Vec<u8>,
    /// Where each read lands before it is appended to `buffer`.
    chunk: Box<[u8]>,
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
            chunk: vec![0; READ_CHUNK].into_boxed_slice(),
        };
        let first = channel.recv().await?;
        check_ready(&first)?;
        let WorkerMessage::Ready { engines, .. } = first else {
            unreachable!("check_ready accepts only `ready`");
        };
        Ok((channel, engines))
    }

    /// Sends one message and flushes it.
    ///
    /// Not cancel-safe: a `send` dropped part way can leave part of a frame
    /// on the pipe, after which the worker must be stopped.
    pub async fn send(&mut self, message: &HostMessage) -> Result<(), ExecError> {
        let frame = message.encode()?;
        #[cfg(feature = "test-hooks")]
        protocol_log::record("host", serde_json::to_value(message));
        self.writer.write_all(&frame).await?;
        self.writer.flush().await?;
        Ok(())
    }

    /// What the worker has sent that the host has not read, waiting for
    /// nothing: `None` when there is nothing; else the next message, or the
    /// error reading it (its end of the pipe closed), or, for part of a
    /// frame, [`ExecError::Truncated`]. Between runs a worker must send
    /// nothing (#135), so anything here breaks the protocol.
    pub async fn pending(&mut self) -> Option<Result<WorkerMessage, ExecError>> {
        // Unconstrained: the task's cooperative budget must not make a
        // ready read look empty.
        let now = tokio::task::unconstrained(tokio::time::timeout(
            std::time::Duration::ZERO,
            self.recv(),
        ))
        .await;
        match now {
            Ok(result) => Some(result),
            Err(_) if !self.buffer.is_empty() => Some(Err(ExecError::Truncated {
                received: self.buffer.len(),
            })),
            Err(_) => None,
        }
    }

    /// Receives the next message.
    pub async fn recv(&mut self) -> Result<WorkerMessage, ExecError> {
        loop {
            if let Some((message, used)) = decode_worker_message(&self.buffer)? {
                self.buffer.drain(..used);
                #[cfg(feature = "test-hooks")]
                protocol_log::record("worker", serde_json::to_value(&message));
                return Ok(message);
            }
            // Read into the scratch chunk and append only what arrived: a
            // cancelled read leaves `buffer` exactly as it was.
            let read = self.reader.read(&mut self.chunk).await?;
            self.buffer.extend_from_slice(&self.chunk[..read]);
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

/// The protocol log of test builds (`test-hooks`, CRD-002): with
/// `CALLGATE_TEST_PROTOCOL_LOG=<file>` set, every message sent or received
/// is appended to the file as one JSON line, `{"from": "host" | "worker",
/// "message": <the message>}`, so a test can check what crossed the
/// boundary. Release builds have no such code.
#[cfg(feature = "test-hooks")]
mod protocol_log {
    use std::io::Write as _;
    use std::sync::Mutex;

    /// One writer at a time, so lines from several workers never interleave.
    static LOG: Mutex<()> = Mutex::new(());

    pub(super) fn record(from: &str, message: serde_json::Result<serde_json::Value>) {
        let Some(path) = std::env::var_os("CALLGATE_TEST_PROTOCOL_LOG") else {
            return;
        };
        let Ok(message) = message else {
            return;
        };
        let mut line = serde_json::json!({"from": from, "message": message}).to_string();
        line.push('\n');
        let _guard = LOG.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let _ = file.write_all(line.as_bytes());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use callgate_proto::{Language, PROTOCOL_VERSION, Stream, WorkerMessage};
    use tokio::io::AsyncWriteExt;

    use super::WorkerChannel;

    /// #135: `pending` says what a worker sent that the host has not read,
    /// without waiting: nothing, a whole message, part of one, or a closed
    /// pipe.
    #[tokio::test]
    async fn exe_001_pending_finds_what_a_worker_sent_without_waiting() {
        use super::ExecError;

        let (host, mut worker) = tokio::io::duplex(1 << 16);
        let (read, write) = tokio::io::split(host);
        let ready = WorkerMessage::Ready {
            protocol: PROTOCOL_VERSION,
            engines: vec![Language::Python],
        };
        worker
            .write_all(&ready.encode().expect("encode"))
            .await
            .expect("write");
        let (mut channel, _) = WorkerChannel::handshake(read, write)
            .await
            .expect("handshake");
        assert!(channel.pending().await.is_none(), "nothing was sent");

        let log = WorkerMessage::Log {
            stream: Stream::Stdout,
            chunk: "stray".into(),
        };
        let frame = log.encode().expect("encode");
        worker.write_all(&frame).await.expect("write");
        // Sent before the host looks: found at once.
        tokio::task::yield_now().await;
        assert!(matches!(channel.pending().await, Some(Ok(message)) if message == log));
        assert!(channel.pending().await.is_none(), "read once");

        let (head, _) = frame.split_at(frame.len() / 2);
        worker.write_all(head).await.expect("write");
        tokio::task::yield_now().await;
        assert!(
            matches!(
                channel.pending().await,
                Some(Err(ExecError::Truncated { .. }))
            ),
            "part of a frame is something sent"
        );

        drop(worker);
        assert!(channel.pending().await.is_some(), "a closed pipe");
    }

    /// A `recv` dropped while a frame is half received loses nothing and adds
    /// nothing: the next `recv` returns that frame whole.
    #[tokio::test]
    async fn exe_001_recv_is_cancel_safe() {
        let (host, mut worker) = tokio::io::duplex(1 << 16);
        let (read, write) = tokio::io::split(host);
        let ready = WorkerMessage::Ready {
            protocol: PROTOCOL_VERSION,
            engines: vec![Language::Python],
        };
        worker
            .write_all(&ready.encode().expect("encode"))
            .await
            .expect("write");
        let (mut channel, _) = WorkerChannel::handshake(read, write)
            .await
            .expect("handshake");

        let log = WorkerMessage::Log {
            stream: Stream::Stdout,
            chunk: "hello".into(),
        };
        let frame = log.encode().expect("encode");
        let (head, tail) = frame.split_at(frame.len() / 2);
        worker.write_all(head).await.expect("write");
        // `recv` takes the head, then waits for the rest; the timeout drops it.
        let cancelled = tokio::time::timeout(Duration::from_millis(50), channel.recv()).await;
        assert!(
            cancelled.is_err(),
            "recv returned before the frame was whole"
        );

        worker.write_all(tail).await.expect("write");
        let received = tokio::time::timeout(Duration::from_secs(10), channel.recv())
            .await
            .expect("no hang")
            .expect("the frame, whole");
        assert_eq!(received, log);
    }
}
