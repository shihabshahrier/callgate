//! A stdio server's process and the MCP transport over its pipes.
//!
//! callgate spawns the server itself, instead of through rmcp's
//! `TokioChildProcess`, so that its stdout passes through [`Lines`] before
//! rmcp reads it (#162). Closing behaves as `TokioChildProcess` does: the
//! server's input closes, it has [`EXIT_WAIT`] to exit, and then it is
//! killed. The process group around it is ended by callgate as before
//! (#138).

use std::future::Future;
use std::io;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use rmcp::RoleClient;
use rmcp::service::{RxJsonRpcMessage, TxJsonRpcMessage};
use rmcp::transport::Transport;
use rmcp::transport::async_rw::AsyncRwTransport;
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout};

use crate::line::{Lines, Oversized};

/// How long a server whose input closed has to exit before it is killed,
/// as rmcp's `TokioChildProcess` gives it.
const EXIT_WAIT: Duration = Duration::from_secs(3);

/// A spawned stdio server, as an MCP client transport.
pub(crate) struct ChildTransport {
    child: Option<Child>,
    transport: AsyncRwTransport<RoleClient, Lines<ChildStdout>, ChildStdin>,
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
        let mut child = command.spawn()?;
        let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            return Err(io::Error::other("the server's pipes were not set up"));
        };
        let stderr = child.stderr.take();
        let transport = AsyncRwTransport::new(Lines::new(stdout, server, oversized), stdin);
        Ok((
            Self {
                child: Some(child),
                transport,
            },
            stderr,
        ))
    }

    /// The server's process id, while it has not been reaped.
    pub(crate) fn id(&self) -> Option<u32> {
        self.child.as_ref()?.id()
    }

    /// Closes the server's input, waits up to [`EXIT_WAIT`] for it to exit,
    /// then kills it.
    async fn shut_down(&mut self) -> io::Result<()> {
        let Some(mut child) = self.child.take() else {
            return Ok(());
        };
        self.transport.close().await?;
        match tokio::time::timeout(EXIT_WAIT, child.wait()).await {
            Ok(Ok(status)) => {
                tracing::debug!(%status, "a stdio server exited once its input closed");
                Ok(())
            }
            Ok(Err(error)) => Err(error),
            Err(_) => child.kill().await,
        }
    }
}

impl Drop for ChildTransport {
    fn drop(&mut self) {
        // Killed and reaped, as `TokioChildProcess` does, so it leaves no
        // zombie; outside a runtime, `kill_on_drop` still kills it.
        if let Some(mut child) = self.child.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            runtime.spawn(async move {
                if let Err(error) = child.kill().await {
                    tracing::warn!(%error, "a stdio server could not be killed");
                }
            });
        }
    }
}

impl Transport<RoleClient> for ChildTransport {
    type Error = io::Error;

    fn send(
        &mut self,
        item: TxJsonRpcMessage<RoleClient>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send + 'static {
        self.transport.send(item)
    }

    fn receive(&mut self) -> impl Future<Output = Option<RxJsonRpcMessage<RoleClient>>> + Send {
        self.transport.receive()
    }

    fn close(&mut self) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.shut_down()
    }
}
