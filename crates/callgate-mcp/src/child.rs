//! A stdio server's process and the MCP transport over its pipes.
//!
//! callgate spawns the server itself, instead of through rmcp's
//! `TokioChildProcess`, so that its stdout passes through [`Lines`] before
//! rmcp reads it (#162), and so that callgate holds the server's process
//! ([`Leader`]). Closing behaves as `TokioChildProcess` does: the server's
//! input closes, it has [`EXIT_WAIT`] to exit, and then it is killed. On
//! Unix the transport never reaps it: its process group reaps it after the
//! group's last signal (#152). Elsewhere, where there are no groups, the
//! transport reaps it.

use std::future::Future;
use std::io;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use rmcp::RoleClient;
use rmcp::service::{RxJsonRpcMessage, TxJsonRpcMessage};
use rmcp::transport::Transport;
use rmcp::transport::async_rw::AsyncRwTransport;
use tokio::process::{ChildStderr, ChildStdin, ChildStdout};

use crate::group::Leader;
use crate::line::{Lines, Oversized};

/// How long a server whose input closed has to exit before it is killed,
/// as rmcp's `TokioChildProcess` gives it.
const EXIT_WAIT: Duration = Duration::from_secs(3);

/// How often a closing transport looks whether the server has exited.
#[cfg(unix)]
const POLL: Duration = Duration::from_millis(20);

/// A spawned stdio server, as an MCP client transport.
pub(crate) struct ChildTransport {
    leader: Leader,
    /// Whether the transport closed (and waited for the server).
    closed: bool,
    transport: AsyncRwTransport<RoleClient, Lines<ChildStdout>, ChildStdin>,
    /// The server's name, and its connection's record of refused answers:
    /// for what is refused after rmcp's parse (#742), and the name for the
    /// log line of its process's end (#736).
    server: String,
    oversized: Arc<Oversized>,
}

impl ChildTransport {
    /// Spawns `command`, server `server`'s, with piped stdin, stdout and
    /// stderr. An answer over the bound on one message is recorded in
    /// `oversized`. Returns the transport and the server's stderr.
    pub(crate) fn spawn(
        server: &str,
        mut command: tokio::process::Command,
        oversized: Arc<Oversized>,
    ) -> io::Result<(Self, Option<ChildStderr>)> {
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // #850 (test-hooks builds only): the record of the exits with no
        // stop has each spawn, just before it.
        #[cfg(feature = "test-hooks")]
        callgate_proto::test_exit::record(&format!("spawn server {server}"));
        let mut child = command.spawn()?;
        let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            return Err(io::Error::other("the server's pipes were not set up"));
        };
        let stderr = child.stderr.take();
        let transport =
            AsyncRwTransport::new(Lines::new(stdout, server, Arc::clone(&oversized)), stdin);
        Ok((
            Self {
                leader: Leader::new(server, child),
                closed: false,
                transport,
                server: server.to_owned(),
                oversized,
            },
            stderr,
        ))
    }

    /// The server's process, which its process group reaps (#152).
    pub(crate) fn leader(&self) -> Leader {
        self.leader.clone()
    }

    /// Closes the server's input, waits up to [`EXIT_WAIT`] for it to exit,
    /// then kills it. On Unix it is not reaped here.
    async fn shut_down(&mut self) -> io::Result<()> {
        if std::mem::replace(&mut self.closed, true) {
            return Ok(());
        }
        self.transport.close().await?;
        #[cfg(unix)]
        {
            let deadline = tokio::time::Instant::now() + EXIT_WAIT;
            while !self.leader.exited() {
                if tokio::time::Instant::now() >= deadline {
                    self.leader.kill();
                    break;
                }
                tokio::time::sleep(POLL).await;
            }
        }
        #[cfg(not(unix))]
        if !self.leader.reap(EXIT_WAIT).await {
            self.leader.kill();
            self.leader.reap(EXIT_WAIT).await;
        }
        // The last thing of the transport's: rmcp's task returns after it,
        // and only then is the connection closed (#736).
        tracing::debug!(server = %self.server, "the server's process ended");
        Ok(())
    }
}

impl Drop for ChildTransport {
    fn drop(&mut self) {
        // Where there are no process groups, killed and reaped, as
        // `TokioChildProcess` does, so it leaves no zombie; outside a
        // runtime, `kill_on_drop` still kills it. On Unix its group does.
        #[cfg(not(unix))]
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let leader = self.leader.clone();
            runtime.spawn(async move {
                leader.kill();
                leader.reap(EXIT_WAIT).await;
            });
        }
    }
}

impl Transport<RoleClient> for ChildTransport {
    type Error = io::Error;

    /// A request is open to the line reader before any byte of it is
    /// written (#453; `Oversized::sending`).
    fn send(
        &mut self,
        item: TxJsonRpcMessage<RoleClient>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send + 'static {
        crate::line::sent_through(&self.oversized, item, |item| self.transport.send(item))
    }

    /// Each message rmcp parses, less those refused after the parse
    /// (TRU-003, #742; `line::refused_after_parse`).
    async fn receive(&mut self) -> Option<RxJsonRpcMessage<RoleClient>> {
        loop {
            let message = self.transport.receive().await?;
            self.oversized.received(&message);
            if !crate::line::refused_after_parse(&self.server, &self.oversized, &message) {
                return Some(message);
            }
        }
    }

    fn close(&mut self) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.shut_down()
    }
}
