//! What the red-team cases through `callgate serve` share: a project
//! directory with its config and journal, `serve` over stdio with its stderr
//! kept in a file, and calls as the model sees their answers.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::stdio::StdioMock;
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::Value;
use tokio::process::{Child, Command};

pub(super) const LIMIT: Duration = Duration::from_secs(60);

/// The journal's MAC key, for a config that loads secrets.
const MAC: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";

pub(super) struct Project {
    pub(super) dir: tempfile::TempDir,
}

/// A running `serve --stdio` and its client.
pub(super) struct Serve {
    child: Child,
    pub(super) client: Client,
    pub(super) pid: u32,
}

impl Project {
    pub(super) fn new() -> Project {
        Project {
            dir: tempfile::tempdir().expect("dir"),
        }
    }

    pub(super) fn path(&self) -> &Path {
        self.dir.path()
    }

    /// `callgate.toml`: version, `mode`, the journal, the `env` secret
    /// store, then `rest` (servers and rules).
    pub(super) fn config(&self, mode: &str, rest: &str) {
        let config = format!(
            "version = 1\n\n[expose]\nmode = \"{mode}\"\n\n[journal]\nstore = {:?}\n\n[secrets]\nbackend = \"env\"\n\n{rest}",
            format!("sqlite:{}", self.path().join("journal.db").display())
        );
        callgate_testkit::home::write_config(&self.path().join("callgate.toml"), &config);
    }

    /// `callgate serve --stdio <args>`, its stderr in `stderr`, with the
    /// journal's MAC key and `env`.
    pub(super) async fn serve(
        &self,
        args: &[&str],
        env: &[(&str, &str)],
        stderr: Option<&Path>,
    ) -> Serve {
        let dir = self.path();
        let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
        command
            .arg("serve")
            .args(args)
            .arg("--stdio")
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("TMPDIR", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .env("CALLGATE_SECRET_CALLGATE_JOURNAL_MAC", MAC)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true);
        match stderr {
            Some(path) => {
                command.stderr(std::fs::File::create(path).expect("stderr file"));
            }
            None => {
                command.stderr(Stdio::inherit());
            }
        }
        // After `env_clear`, which also drops variables set before it.
        for (key, value) in env {
            command.env(key, value);
        }
        let mut child = command.spawn().expect("start callgate serve");
        let pid = child.id().expect("serve's pid");
        let transport =
            IntoTransport::<RoleClient, std::io::Error, TransportAdapterAsyncRW>::into_transport((
                child.stdout.take().expect("stdout"),
                child.stdin.take().expect("stdin"),
            ));
        let client = tokio::time::timeout(
            LIMIT,
            rmcp::serve_client_with_lifecycle((), transport, Revision::V2026_07_28.lifecycle()),
        )
        .await
        .expect("handshake in time")
        .expect("handshake with callgate serve --stdio");
        Serve { child, client, pid }
    }

    /// Every file of the journal database, run together.
    pub(super) fn journal_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        for entry in std::fs::read_dir(self.path()).expect("dir").flatten() {
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with("journal.db")
            {
                bytes.extend(std::fs::read(entry.path()).unwrap_or_default());
            }
        }
        bytes
    }
}

impl Serve {
    /// Ends the session and waits for serve to exit.
    pub(super) async fn stop(mut self) {
        drop(self.client);
        if tokio::time::timeout(LIMIT, self.child.wait())
            .await
            .is_err()
        {
            let _ = self.child.start_kill();
            let _ = self.child.wait().await;
        }
    }
}

/// `[server.<name>]` for a testkit stdio mock, with `extra` lines.
pub(super) fn server(name: &str, mock: &StdioMock, extra: &str) -> String {
    let args: Vec<String> = mock.args().iter().map(|a| format!("{a:?}")).collect();
    format!(
        "[server.{name}]\ncommand = {:?}\nargs    = [{}]\n{extra}\n",
        mock.program().display().to_string(),
        args.join(", ")
    )
}

/// `tool` called with `arguments`: the answer as the model gets it, as
/// JSON (a JSON-RPC error becomes `{"rpc_error": "<message>"}`).
pub(super) async fn call(client: &Client, tool: &str, arguments: Value) -> Value {
    let Value::Object(arguments) = arguments else {
        panic!("arguments must be an object")
    };
    let answer = tokio::time::timeout(
        LIMIT,
        client.call_tool(CallToolRequestParams::new(tool.to_owned()).with_arguments(arguments)),
    )
    .await
    .unwrap_or_else(|_| panic!("{tool}: no answer in time"));
    match answer {
        Ok(result) => serde_json::to_value(result).expect("json"),
        Err(error) => serde_json::json!({"rpc_error": error.to_string()}),
    }
}

/// `bytes` contains `needle`.
pub(super) fn contains(bytes: &[u8], needle: &str) -> bool {
    !needle.is_empty()
        && bytes
            .windows(needle.len())
            .any(|window| window == needle.as_bytes())
}

/// A file serve wrote, or nothing.
pub(super) fn read(path: &PathBuf) -> Vec<u8> {
    std::fs::read(path).unwrap_or_default()
}
