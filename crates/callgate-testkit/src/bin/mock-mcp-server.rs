//! The testkit's mock MCP server as a process (see `callgate_testkit::stdio`).

use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    callgate_testkit::stdio::run_mock_process(std::env::args().skip(1).collect()).await
}
