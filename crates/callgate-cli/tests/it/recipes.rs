//! DX-003 (#693, criterion 5): each recipe page and each client page, run
//! as written.
//!
//! A row reads its page from the repository and takes its fenced blocks in
//! order. An HTML comment directly before a block says what the block is;
//! neither GitHub nor the site shows it:
//!
//! - no comment, an `sh` block: a reader's commands, run as one `bash -e
//!   -o pipefail` script in the page's working directory, which must exit
//!   0. Anything `callgate secrets set` asks for is answered with a fake
//!   token, as a reader would paste one;
//! - `<!-- recipe: config NAME -->`: a config, written to `NAME`, which
//!   `callgate check NAME` must accept;
//! - `<!-- recipe: file NAME -->`: a file the reader writes (a client's
//!   config, fixtures, a script), written to `NAME`. A `~/` path is in the
//!   scratch home, any other in the working directory;
//! - `<!-- recipe: output -->`: what the `sh` block before it prints. Each
//!   of its lines must be a line of that block's stdout, where `…` stands
//!   for any text;
//! - `<!-- recipe: client TOOL … answers OUTCOME -->` before an `sh` block:
//!   the row plays the reader's client, as the quickstart's runner does. It
//!   starts `callgate serve --stdio` in the working directory and calls
//!   `TOOL`: `call_tool <server.tool> <arguments as JSON>`, or
//!   `execute_code <file>` with a file the page wrote. When the block holds
//!   `<ID>`, the block answers the call's approval while the call waits;
//!   otherwise the call ends before the block runs. `OUTCOME` is `ok`, or
//!   the error code the answer must name;
//! - `<!-- recipe: not run: REASON -->`: a block the row does not run, for
//!   `REASON` (a real client, a real account, a container). The row prints
//!   each one.
//!
//! Any other block without a comment fails the row, so every block of a
//! page is checked, run, or said not to be. In a block, `<ID>` is the
//! oldest pending approval (`approvals list --json`) and `<RUN>` the newest
//! run (`runs list --json`), as a reader copies them from the listing.
//!
//! The pages' server is `github`, with GitHub's tools and a token in the
//! secret store. A config is checked as written; then, so that no row
//! reaches GitHub, the test kit's mock stands in for that server: its
//! `command` and `args` become the mock's, with the same tools. Every
//! command runs with this build's binaries first on `PATH`, in a scratch
//! home, with the test build's file-backed keychain
//! (`CALLGATE_TEST_KEYCHAIN=mock`).

use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use callgate_testkit::Revision;
use callgate_testkit::stdio::{Scenario, StdioMock};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::service::RunningService;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};

use crate::support::{Run, SANDBOX_DEADLINE, run_with_input};

type Client = RunningService<RoleClient, ()>;

/// One command block, one `check`, one call.
const LIMIT: Duration = Duration::from_secs(60);
/// What a reader pastes when `callgate secrets set` asks for a value.
const TYPED: &str = "ghp_EXAMPLE0000000000000000000000000000\n";

/// The client pages, in SUMMARY.md's order.
const CLIENTS: [&str; 6] = [
    "docs/clients/claude-code.md",
    "docs/clients/cursor.md",
    "docs/clients/claude-desktop.md",
    "docs/clients/codex.md",
    "docs/clients/vscode.md",
    "docs/clients/goose.md",
];

/// The recipes the ruling on #693 lists (8167891071), in its order.
const RECIPES: [&str; 13] = [
    "docs/recipes/allow-reads-ask-before-writes.md",
    "docs/recipes/labels-and-no-trifecta.md",
    "docs/recipes/approvals-in-the-terminal.md",
    "docs/recipes/plan-preview.md",
    "docs/recipes/approval-callback.md",
    "docs/recipes/secrets.md",
    "docs/recipes/move-a-token.md",
    "docs/recipes/journal.md",
    "docs/recipes/remote-server.md",
    "docs/reference/docker.md",
    "docs/recipes/benchmark.md",
    "docs/recipes/tool-pins.md",
    "docs/recipes/testing-a-policy.md",
];

/// The other pages criterion 6 to 8 ask for.
const USER_PAGES: [&str; 3] = [
    "docs/how-it-works.md",
    "docs/security/overview.md",
    "docs/planned.md",
];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn dx_003_the_summary_lists_the_clients_the_recipes_and_the_user_pages() {
    let summary = read(&root().join("site/SUMMARY.md"));
    let mut missing = Vec::new();
    for page in CLIENTS.iter().chain(&RECIPES).chain(&USER_PAGES) {
        if !summary.contains(&format!("]({page})")) || !root().join(page).is_file() {
            missing.push(*page);
        }
    }
    assert!(
        missing.is_empty(),
        "pages SUMMARY.md does not list, or that do not exist: {missing:?}"
    );
}

/// One fenced block of a page, with the comment before it.
#[derive(Debug)]
struct Block {
    mark: Option<String>,
    lang: String,
    body: String,
    line: usize,
}

/// `text`'s fenced blocks in order. A mark must stand directly before its
/// block, blank lines aside.
fn blocks(page: &str, text: &str) -> Vec<Block> {
    let mut found = Vec::new();
    let mut mark: Option<(usize, String)> = None;
    let mut lines = text.lines().enumerate();
    while let Some((at, line)) = lines.next() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("<!-- recipe:") {
            let rest = rest
                .strip_suffix("-->")
                .unwrap_or_else(|| panic!("{page}:{}: a mark is one line", at + 1));
            assert!(
                mark.is_none(),
                "{page}:{}: two marks before one block",
                at + 1
            );
            mark = Some((at + 1, rest.trim().to_owned()));
            continue;
        }
        let Some(info) = trimmed.strip_prefix("```") else {
            if let Some((marked, _)) = &mark {
                assert!(
                    trimmed.is_empty(),
                    "{page}:{marked}: the mark is not directly before a block"
                );
            }
            continue;
        };
        let indent = line.len() - line.trim_start().len();
        let lang = info.split_whitespace().next().unwrap_or("").to_owned();
        let mut body = String::new();
        for (_, line) in lines.by_ref() {
            if line.trim() == "```" {
                break;
            }
            body.push_str(line.get(indent..).unwrap_or(line.trim_start()));
            body.push('\n');
        }
        found.push(Block {
            mark: mark.take().map(|(_, mark)| mark),
            lang,
            body,
            line: at + 1,
        });
    }
    if let Some((marked, _)) = mark {
        panic!("{page}:{marked}: a mark after the last block");
    }
    found
}

/// The pages' `github` server, as the test kit's mock: GitHub's tools that
/// the pages call, each answered with a line of text.
fn github() -> StdioMock {
    let tool = |name: &str, properties: Value| {
        json!({"name": name, "description": format!("GitHub's {name}."),
               "inputSchema": {"type": "object", "properties": properties}})
    };
    let text = json!({"type": "string"});
    let number = json!({"type": "integer"});
    let repo = json!({"owner": text, "repo": text});
    let with = |more: Value| {
        let mut all = repo.clone();
        for (key, value) in more.as_object().expect("properties") {
            all[key] = value.clone();
        }
        all
    };
    StdioMock::new(
        &Scenario::from_json(
            &json!({
                "name": "github",
                "tools": [
                    tool("list_issues", repo.clone()),
                    tool("get_issue", with(json!({"issue_number": number}))),
                    tool("get_file_contents", with(json!({"path": text}))),
                    tool("create_issue", with(json!({"title": text, "body": text}))),
                    tool("create_pull_request",
                         with(json!({"title": text, "head": text, "base": text}))),
                ],
                "responses": {
                    "list_issues": {"text": "#7 The install link is broken"},
                    "get_issue": {"text": "#7 The install link is broken"},
                    "get_file_contents": {"text": "salaries.csv"},
                    "create_issue": {"text": "created issue #8"},
                    "create_pull_request": {"text": "opened pull request #9"}
                }
            })
            .to_string(),
        )
        .expect("the github scenario"),
    )
}

/// A call the row made as the page's client, and what its answer must be.
struct Call {
    what: String,
    outcome: String,
    answer: tokio::task::JoinHandle<Value>,
}

/// Whether `line` is `wanted`, where each `…` in `wanted` stands for any
/// text: the part before the first `…` starts the line, the part after the
/// last ends it, and the parts between come in order.
fn matches(wanted: &str, line: &str) -> bool {
    let parts: Vec<&str> = wanted.split('…').collect();
    let [first, middle @ .., last] = parts.as_slice() else {
        return wanted == line;
    };
    let Some(mut rest) = line.strip_prefix(first) else {
        return false;
    };
    for part in middle {
        let Some(at) = rest.find(part) else {
            return false;
        };
        rest = &rest[at + part.len()..];
    }
    rest.ends_with(last)
}

/// A page's scratch machine.
struct Machine {
    page: String,
    home: PathBuf,
    work: PathBuf,
    path: String,
    mock: StdioMock,
    serve: Option<(tokio::process::Child, Client)>,
    calls: Vec<Call>,
    /// The stdout of the last `sh` block run.
    printed: Option<String>,
    not_run: Vec<String>,
    _dir: tempfile::TempDir,
}

impl Machine {
    fn new(page: &str) -> Machine {
        let dir = tempfile::tempdir().expect("scratch");
        let home = dir.path().join("home");
        let work = dir.path().join("work");
        std::fs::create_dir_all(&home).expect("home");
        std::fs::create_dir_all(&work).expect("work");
        // The real keychain's names index makes callgate's data directory
        // with mode 700 (`update_index`, callgate-secrets' keychain.rs).
        // The test build's mock keychain writes its own file there first,
        // with the umask's mode, which `tools` and `serve` then refuse
        // (#299). So it is made here as the real keychain makes it.
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(home.join(".local/share/callgate"))
            .expect("callgate's data directory");
        let bin = Path::new(env!("CARGO_BIN_EXE_callgate"))
            .parent()
            .expect("the binaries' directory")
            .display()
            .to_string();
        Machine {
            page: page.to_owned(),
            home,
            work,
            path: format!("{bin}:/usr/bin:/bin"),
            mock: github(),
            serve: None,
            calls: Vec::new(),
            printed: None,
            not_run: Vec::new(),
            _dir: dir,
        }
    }

    /// `name` on this machine: `~/` is the scratch home.
    fn place(&self, name: &str) -> PathBuf {
        match name.strip_prefix("~/") {
            Some(rest) => self.home.join(rest),
            None => self.work.join(name),
        }
    }

    /// `script` through bash, in the working directory, as the reader's
    /// shell runs it.
    fn bash(&self, script: &str) -> Run {
        let mut command = Command::new("bash");
        command.args(["-e", "-o", "pipefail", "-c", script]);
        tokio::task::block_in_place(|| {
            run_with_input(
                &mut command,
                &self.work,
                &self.home,
                &[
                    ("PATH", self.path.as_str()),
                    ("CALLGATE_TEST_KEYCHAIN", "mock"),
                ],
                TYPED,
                LIMIT,
            )
        })
    }

    /// `callgate <args>`, which must exit 0; its stdout, parsed.
    fn json(&self, args: &str) -> Value {
        let run = self.bash(&format!("callgate {args}"));
        assert_eq!(
            run.code,
            Some(0),
            "{}: `callgate {args}`: {}",
            self.page,
            run.stderr
        );
        serde_json::from_str(&run.stdout)
            .unwrap_or_else(|e| panic!("{}: `callgate {args}`: {e}: {}", self.page, run.stdout))
    }

    /// Writes a `config` or `file` block to `name`; a config is checked as
    /// written, and then the mock stands in for its `github`.
    fn write(&self, name: &str, body: &str, config: bool, line: usize) {
        let path = self.place(name);
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("its directory");
        std::fs::write(&path, body).expect("the block's file");
        if !config {
            return;
        }
        let run = self.bash(&format!("callgate check '{}'", path.display()));
        assert_eq!(
            run.code,
            Some(0),
            "{}:{line}: `callgate check` refuses the config:\n{}{}",
            self.page,
            run.stdout,
            run.stderr
        );
        let mut config: toml::Table = body.parse().expect("a config is TOML");
        let Some(servers) = config.get_mut("server").and_then(|s| s.as_table_mut()) else {
            return;
        };
        let mut stood_in = false;
        for (name, server) in servers.iter_mut() {
            let Some(server) = server.as_table_mut() else {
                continue;
            };
            if !server.contains_key("command") {
                continue;
            }
            assert_eq!(
                name, "github",
                "{}:{line}: the rows' mock stands in for `github` only",
                self.page
            );
            server.insert(
                "command".into(),
                toml::Value::String(self.mock.program().display().to_string()),
            );
            server.insert(
                "args".into(),
                toml::Value::Array(
                    self.mock
                        .args()
                        .into_iter()
                        .map(toml::Value::String)
                        .collect(),
                ),
            );
            stood_in = true;
        }
        if stood_in {
            std::fs::write(&path, toml::to_string(&config).expect("TOML")).expect("the config");
        }
    }

    /// `callgate serve --stdio` in the working directory, as the reader's
    /// client starts it; once per page.
    async fn client(&mut self) -> rmcp::service::Peer<RoleClient> {
        if let Some((_, client)) = &self.serve {
            return client.peer().clone();
        }
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_callgate"));
        command
            .args(["serve", "--stdio"])
            .current_dir(&self.work)
            .env_clear()
            .env("PATH", &self.path)
            .env("HOME", &self.home)
            .env("TMPDIR", &self.home)
            .env("XDG_CONFIG_HOME", self.home.join(".config"))
            .env("XDG_DATA_HOME", self.home.join(".local/share"))
            .env("CALLGATE_TEST_KEYCHAIN", "mock")
            .env("NO_COLOR", "1")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        let mut child = command.spawn().expect("start callgate serve");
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
        let peer = client.peer().clone();
        self.serve = Some((child, client));
        peer
    }

    /// Starts the call a `client` mark names.
    async fn call(&mut self, mark: &str, line: usize) {
        let (call, outcome) = mark
            .rsplit_once(" answers ")
            .unwrap_or_else(|| panic!("{}:{line}: a client mark says what it answers", self.page));
        let (tool, rest) = call.split_once(' ').unwrap_or((call, ""));
        let arguments = match tool {
            "call_tool" => {
                let (name, arguments) = rest.split_once(' ').unwrap_or((rest, "{}"));
                let arguments: Value = serde_json::from_str(arguments)
                    .unwrap_or_else(|e| panic!("{}:{line}: the call's arguments: {e}", self.page));
                json!({"tool": name, "arguments": arguments})
            }
            "execute_code" => json!({"code": read(&self.place(rest.trim()))}),
            other => panic!(
                "{}:{line}: a client calls call_tool or execute_code, not {other}",
                self.page
            ),
        };
        let Value::Object(arguments) = arguments else {
            unreachable!()
        };
        let peer = self.client().await;
        let code = tool == "execute_code";
        let tool = tool.to_owned();
        let answer = tokio::spawn(async move {
            let deadline = Instant::now() + SANDBOX_DEADLINE;
            loop {
                let answer = tokio::time::timeout(
                    SANDBOX_DEADLINE,
                    peer.call_tool(
                        CallToolRequestParams::new(tool.clone()).with_arguments(arguments.clone()),
                    ),
                )
                .await
                .expect("an answer in time");
                let answer = match answer {
                    Ok(result) => serde_json::to_value(result).expect("json"),
                    Err(rmcp::ServiceError::McpError(error)) => {
                        json!({"rpc_error": error.to_string()})
                    }
                    Err(error) => json!({"transport_error": error.to_string()}),
                };
                // A sandbox the loaded host has not started yet (#497).
                if code
                    && answer.to_string().contains("executor_unavailable")
                    && Instant::now() < deadline
                {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    continue;
                }
                return answer;
            }
        });
        self.calls.push(Call {
            what: format!("{}:{line}: {call}", self.page),
            outcome: outcome.trim().to_owned(),
            answer,
        });
    }

    /// Waits for every call started so far, and checks each answer.
    async fn answered(&mut self) {
        for call in self.calls.drain(..) {
            let answer = tokio::time::timeout(SANDBOX_DEADLINE, call.answer)
                .await
                .unwrap_or_else(|_| panic!("{}: no answer in time", call.what))
                .expect("the call's task");
            let text = answer.to_string();
            let refused = answer["isError"] == true
                || answer.get("rpc_error").is_some()
                || answer.get("transport_error").is_some();
            let wanted = if call.outcome == "ok" {
                !refused
            } else {
                refused && text.contains(&call.outcome)
            };
            assert!(
                wanted,
                "{}: not answered `{}`: {text}",
                call.what, call.outcome
            );
        }
    }

    /// The oldest pending approval's id, once one is pending.
    async fn pending(&self) -> String {
        let deadline = Instant::now() + SANDBOX_DEADLINE;
        loop {
            let listed = self.json("approvals list --json");
            if let Some(id) = listed[0]["id"].as_str() {
                return id.to_owned();
            }
            assert!(
                Instant::now() < deadline,
                "{}: no approval is pending",
                self.page
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    /// Runs an `sh` block, its placeholders filled.
    async fn commands(&mut self, block: &Block) {
        let mut script = block.body.clone();
        if script.contains("<ID>") {
            let id = self.pending().await;
            script = script.replace("<ID>", &id);
        } else {
            self.answered().await;
        }
        if script.contains("<RUN>") {
            let runs = self.json("runs list --json");
            let id = runs["runs"][0]["id"]
                .as_str()
                .unwrap_or_else(|| panic!("{}:{}: no run to name: {runs}", self.page, block.line))
                .to_owned();
            script = script.replace("<RUN>", &id);
        }
        let run = self.bash(&script);
        assert_eq!(
            run.code,
            Some(0),
            "{}:{}: the block exits {:?}:\n{script}\nstdout:\n{}\nstderr:\n{}",
            self.page,
            block.line,
            run.code,
            run.stdout,
            run.stderr
        );
        self.printed = Some(run.stdout);
    }

    /// Checks an `output` block against what the block before it printed.
    fn output(&self, block: &Block) {
        let printed = self.printed.as_deref().unwrap_or_else(|| {
            panic!(
                "{}:{}: an output block after no command",
                self.page, block.line
            )
        });
        for wanted in block.body.lines().filter(|l| !l.trim().is_empty()) {
            let shown = printed
                .lines()
                .any(|line| matches(wanted.trim_end(), line.trim_end()));
            assert!(
                shown,
                "{}:{}: `{wanted}` is not what the block before printed:\n{printed}",
                self.page, block.line
            );
        }
    }

    async fn stop(&mut self) {
        self.answered().await;
        if let Some((mut child, client)) = self.serve.take() {
            let _ = client.cancel().await;
            let _ = tokio::time::timeout(LIMIT, child.wait()).await;
        }
    }
}

/// `page`'s blocks, each checked, run or said not to be.
async fn runs_as_written(page: &'static str) {
    let text = read(&root().join(page));
    runs_text(page, &text).await;
}

/// [`runs_as_written`] on `text`, the page `page`.
async fn runs_text(page: &str, text: &str) {
    let blocks = blocks(page, text);
    assert!(!blocks.is_empty(), "{page}: no block");
    let mut machine = Machine::new(page);
    for block in &blocks {
        let mark = block.mark.as_deref().unwrap_or("");
        if let Some(reason) = mark.strip_prefix("not run:") {
            assert!(
                !reason.trim().is_empty(),
                "{page}:{}: say why a block is not run",
                block.line
            );
            machine
                .not_run
                .push(format!("{page}:{}: {}", block.line, reason.trim()));
        } else if let Some(name) = mark.strip_prefix("config ") {
            machine.write(name.trim(), &block.body, true, block.line);
        } else if let Some(name) = mark.strip_prefix("file ") {
            machine.write(name.trim(), &block.body, false, block.line);
        } else if mark == "output" {
            machine.output(block);
        } else if let Some(call) = mark.strip_prefix("client ") {
            assert_eq!(
                block.lang, "sh",
                "{page}:{}: a client mark before sh",
                block.line
            );
            machine.call(call, block.line).await;
            machine.commands(block).await;
        } else if mark.is_empty() && block.lang == "sh" {
            machine.commands(block).await;
        } else if mark.is_empty() {
            panic!(
                "{page}:{}: a `{}` block that is neither run, checked, nor said not to be",
                block.line, block.lang
            );
        } else {
            panic!("{page}:{}: an unknown mark `{mark}`", block.line);
        }
    }
    machine.stop().await;
    for not_run in &machine.not_run {
        eprintln!("not run: {not_run}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_003_client_page_claude_code_runs_as_written() {
    runs_as_written(CLIENTS[0]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_003_client_page_cursor_runs_as_written() {
    runs_as_written(CLIENTS[1]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_003_client_page_claude_desktop_runs_as_written() {
    runs_as_written(CLIENTS[2]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_003_client_page_codex_runs_as_written() {
    runs_as_written(CLIENTS[3]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_003_client_page_vscode_runs_as_written() {
    runs_as_written(CLIENTS[4]).await;
}

/// #762 (criterion 4): goose's page runs as written, with a throwaway goose
/// config and the test kit's mock, as the other client pages do.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_003_client_page_goose_runs_as_written() {
    runs_as_written(CLIENTS[5]).await;
}

/// #762 (criteria 3, 4 and 5): every client `init --client` takes, read
/// from `callgate init --help`, has a page `docs/clients/<client>.md`;
/// `site/SUMMARY.md` lists it and the README's Documentation table links
/// it; and the README's quickstart names exactly those clients, by their
/// pages' titles, among the configs `init` reads. A client added to the
/// flag and not to the pages and the README fails it.
#[test]
fn dx_003_every_client_init_takes_has_a_page_that_the_readme_and_the_summary_name() {
    let dir = tempfile::tempdir().expect("a directory");
    let help = crate::support::callgate(dir.path(), &["init", "--help"]);
    assert_eq!(help.code, Some(0), "{}", help.stderr);
    let flag = help
        .stdout
        .lines()
        .find(|line| line.trim_start().starts_with("--client <CLIENT>"))
        .expect("init --help shows --client");
    let values = flag
        .split_once("[possible values: ")
        .and_then(|(_, rest)| rest.split_once(']'))
        .map(|(values, _)| values)
        .expect("--client's possible values");
    let clients: Vec<&str> = values.split(", ").collect();
    assert!(clients.len() >= 6, "{clients:?}");
    let summary = read(&root().join("site/SUMMARY.md"));
    let readme = read(&root().join("README.md"));
    let table = readme
        .lines()
        .find(|line| line.starts_with("| Clients |"))
        .expect("the README's Documentation table has a Clients row");
    let named = readme
        .split_once("reads your MCP clients' configs (")
        .and_then(|(_, rest)| rest.split_once(')'))
        .map(|(names, _)| names)
        .expect("the README's quickstart names the clients init reads");
    let mut named: Vec<&str> = named
        .split(", ")
        .flat_map(|part| part.split(" and "))
        .map(str::trim)
        .collect();
    named.sort_unstable();
    let mut titles = Vec::new();
    for client in &clients {
        let page = format!("docs/clients/{client}.md");
        let path = root().join(&page);
        assert!(path.is_file(), "`--client {client}` has no page {page}");
        let text = read(&path);
        let title = text
            .lines()
            .next()
            .and_then(|line| line.strip_prefix("# "))
            .unwrap_or_else(|| panic!("{page} does not open with its title"))
            .to_owned();
        assert!(
            summary.contains(&format!("]({page})")),
            "SUMMARY.md does not list {page}"
        );
        assert!(
            table.contains(&format!("]({page})")),
            "the README's table does not link {page}"
        );
        titles.push(title);
    }
    titles.sort_unstable();
    assert_eq!(
        named, titles,
        "the clients the README's quickstart names, and the titles of the pages of the \
         clients `init --client` takes"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_003_recipe_allow_reads_ask_before_writes_runs_as_written() {
    runs_as_written(RECIPES[0]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_003_recipe_labels_and_no_trifecta_runs_as_written() {
    runs_as_written(RECIPES[1]).await;
}

/// Its approvals land within the page's `[approvals] short_wait` (30 s),
/// so each call is made live: under a load that delays an answer past it,
/// the call ends `approval_pending` instead, and this row fails for the
/// load, not the page (#736).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_003_recipe_approvals_in_the_terminal_runs_as_written() {
    runs_as_written(RECIPES[2]).await;
}

/// As the terminal recipe's row: the plan is approved within the short
/// wait, so the script runs live (#736).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_003_recipe_plan_preview_runs_as_written() {
    runs_as_written(RECIPES[3]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_003_recipe_approval_callback_runs_as_written() {
    runs_as_written(RECIPES[4]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_003_recipe_secrets_runs_as_written() {
    runs_as_written(RECIPES[5]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_003_recipe_move_a_token_runs_as_written() {
    runs_as_written(RECIPES[6]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_003_recipe_journal_runs_as_written() {
    runs_as_written(RECIPES[7]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_003_recipe_remote_server_runs_as_written() {
    runs_as_written(RECIPES[8]).await;
}

/// Every block of the Docker page needs docker and callgate's image, so
/// none runs here: the row holds that each says so, with its reason.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_003_recipe_docker_says_why_no_block_runs_here() {
    says_why_no_block_runs(RECIPES[9]).await;
}

/// Every block of the benchmark page needs a clone, uv or a paid model, so
/// none runs here: the row holds that each says so, with its reason.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_003_recipe_benchmark_says_why_no_block_runs_here() {
    says_why_no_block_runs(RECIPES[10]).await;
}

/// `page`, each of whose blocks is marked not run, with a reason: what its
/// row is named for (the architect's source read of a01ba77e, 8181440060).
async fn says_why_no_block_runs(page: &'static str) {
    let text = read(&root().join(page));
    let run: Vec<usize> = blocks(page, &text)
        .iter()
        .filter(|block| {
            !block
                .mark
                .as_deref()
                .is_some_and(|mark| mark.starts_with("not run:"))
        })
        .map(|block| block.line)
        .collect();
    assert!(
        run.is_empty(),
        "{page}: blocks not marked `not run` at lines {run:?}"
    );
    runs_text(page, &text).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_003_recipe_tool_pins_runs_as_written() {
    runs_as_written(RECIPES[11]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_003_recipe_testing_a_policy_runs_as_written() {
    runs_as_written(RECIPES[12]).await;
}

/// The runner's own rules, on pages of its own: a block nobody accounts
/// for, a mark away from its block, a failing command, a config `check`
/// refuses and an output that was not printed each fail it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_003_the_runner_refuses_a_block_nobody_accounts_for() {
    let ended = tokio::spawn(runs_text("unmarked.md", "```toml\nversion = 1\n```\n")).await;
    let message = panic_text(ended);
    assert!(
        message.contains(
            "unmarked.md:1: a `toml` block that is neither run, checked, nor said not to be"
        ),
        "{message}"
    );
}

#[test]
fn dx_003_the_runner_refuses_a_mark_away_from_its_block() {
    let ended = std::panic::catch_unwind(|| {
        blocks(
            "away.md",
            "<!-- recipe: not run: a reason -->\nSome prose.\n\n```sh\ntrue\n```\n",
        )
    });
    let message = match ended {
        Ok(_) => String::new(),
        Err(panic) => panic.downcast_ref::<String>().cloned().unwrap_or_default(),
    };
    assert!(
        message.contains("away.md:1: the mark is not directly before a block"),
        "{message}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_003_the_runner_fails_at_a_failing_command() {
    let ended = tokio::spawn(runs_text(
        "failing.md",
        "```sh\ntrue\nfalse\necho after\n```\n",
    ))
    .await;
    let message = panic_text(ended);
    assert!(
        message.contains("failing.md:1: the block exits Some(1)") && !message.contains("\nafter\n"),
        "{message}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_003_the_runner_holds_a_config_to_check() {
    let ended = tokio::spawn(runs_text(
        "config.md",
        "<!-- recipe: config callgate.toml -->\n```toml\nversion = 1\n[nothing]\n```\n",
    ))
    .await;
    let message = panic_text(ended);
    assert!(
        message.contains("config.md:2: `callgate check` refuses the config"),
        "{message}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_003_the_runner_holds_an_output_block_to_what_was_printed() {
    let ended = tokio::spawn(runs_text(
        "output.md",
        "```sh\necho 'ok    one'\n```\n\n<!-- recipe: output -->\n```text\nok    two\n```\n",
    ))
    .await;
    let message = panic_text(ended);
    assert!(
        message.contains("output.md:6: `ok    two` is not what the block before printed"),
        "{message}"
    );
}

#[test]
fn dx_003_the_runners_ellipsis_stands_for_any_text_and_nothing_else() {
    assert!(matches(
        "would write: …/callgate.toml",
        "would write: /w/callgate.toml"
    ));
    assert!(matches("a … b … c", "a 1 b 2 c"));
    assert!(matches("ok    one", "ok    one"));
    assert!(!matches("ok    one", "ok    one two"));
    assert!(!matches(
        "would write: …/callgate.toml",
        "would write: /w/callgate.toml.bak"
    ));
    assert!(!matches(
        "would write: …/callgate.toml",
        "it would write: /w/callgate.toml"
    ));
    assert!(!matches("a … b … c", "a 1 c 2 b"));
}

/// The panic message of a task that must have panicked.
fn panic_text(ended: Result<(), tokio::task::JoinError>) -> String {
    match ended {
        Ok(()) => String::new(),
        Err(error) => match error.try_into_panic() {
            Ok(panic) => panic
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| panic.downcast_ref::<&str>().map(|s| (*s).to_owned()))
                .unwrap_or_default(),
            Err(_) => String::new(),
        },
    }
}

/// The callback recipe's Python check of `Callgate-Signature` (a block the
/// reader copies into a program that decides approvals), run as written
/// against signatures made as callgate makes them (`approval_flows`'s
/// `signature`, which the approval rows hold callgate's own to): a request
/// and an answer pass; another secret, a `t` more than 5 minutes old, and a
/// request's signature read as an answer are refused (the architect's
/// source read of a01ba77e, 8181440060).
#[test]
fn dx_003_the_callback_recipes_signature_check_takes_callgates_and_refuses_others() {
    use crate::approval_flows::{CALLBACK_SECRET, now_s, signature};

    let page = "docs/recipes/approval-callback.md";
    let text = read(&root().join(page));
    let check = blocks(page, &text)
        .into_iter()
        .find(|block| block.lang == "python")
        .expect("the page's Python check")
        .body;
    let dir = tempfile::tempdir().expect("a directory");
    std::fs::write(dir.path().join("signed.py"), check).expect("signed.py");
    let body = r#"{"id": "apr_01M6F8", "answer": "approve"}"#;
    let now = now_s();
    let request = signature("request", now, body.as_bytes());
    let answer = signature("answer", now, body.as_bytes());
    let old = signature("answer", now - 400, body.as_bytes());
    let cases = [
        ("a request", CALLBACK_SECRET, "request", &request, true),
        ("an answer", CALLBACK_SECRET, "answer", &answer, true),
        (
            "another secret",
            "another-secret-0000",
            "answer",
            &answer,
            false,
        ),
        ("a t 400 s old", CALLBACK_SECRET, "answer", &old, false),
        (
            "a request's signature as an answer",
            CALLBACK_SECRET,
            "answer",
            &request,
            false,
        ),
    ];
    let input = serde_json::to_string(
        &cases
            .iter()
            .map(|(_, secret, direction, header, _)| json!([secret, direction, header, body]))
            .collect::<Vec<_>>(),
    )
    .expect("json");
    let driver = format!(
        "import json, sys\nsys.path.insert(0, {:?})\nfrom signed import signed\n\
         cases = json.load(sys.stdin)\n\
         print(json.dumps([signed(s.encode(), d, h, b.encode()) for s, d, h, b in cases]))\n",
        dir.path().display().to_string()
    );
    let mut python = Command::new("python3")
        .args(["-I", "-c", &driver])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("python3");
    {
        use std::io::Write as _;
        python
            .stdin
            .take()
            .expect("stdin")
            .write_all(input.as_bytes())
            .expect("the cases");
    }
    let output = python.wait_with_output().expect("python3's output");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "the page's check failed to run: {stderr}"
    );
    let got: Vec<bool> = serde_json::from_slice(&output.stdout).expect("a list of booleans");
    let wrong: Vec<String> = cases
        .iter()
        .zip(&got)
        .filter(|((_, _, _, _, want), got)| want != *got)
        .map(|((what, _, _, _, want), got)| format!("{what}: wanted {want}, got {got}"))
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
