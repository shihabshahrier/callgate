//! The testkit's mock MCP server as a process (see `callgate_testkit::stdio`).

use std::process::ExitCode;

// One thread: many tests start mocks in parallel.
#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    callgate_testkit::stdio::run_mock_process(std::env::args().skip(1).collect()).await
}
