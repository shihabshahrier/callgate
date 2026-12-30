//! DX-001 (#196): the README's quickstart, run as written. The docs walk
//! (#177) passed by hand; this test keeps it passing.
//!
//! The steps come from README.md's `## Quickstart` section, not from a copy:
//! each line of a `sh` block runs through `sh -c` exactly as the README
//! writes it, in order, on a scratch HOME, with this build's `callgate`
//! first on `PATH`. A `case … esac`, a `for … done` and a here-document
//! (the rule a user adds to the config) each run as one command. The
//! config directory is the one the README's `case` block chooses on Linux,
//! given to each step as `dir` (#693: the quickstart's blocks run as written
//! on Linux and macOS). Between them, the test does only what the README's
//! prose tells the user to do:
//!
//! - the install block (`pipx install`) is not run: the binaries are this
//!   build's;
//! - the keychain `init` is not run: the scratch machine has no keychain,
//!   and the README's `--secrets file` path follows it;
//! - "`init` then lists the lines to add ... and stops; add them and run it
//!   again": before the `--secrets file` block, its `init` runs once,
//!   stops listing the lines, and the test adds the token's line (the
//!   block adds the journal key's);
//! - "Restart the client": the client entry `init` wrote is started as the
//!   client would, and one call goes through it;
//! - `runs show <ID>`, which the README names after its last block, runs
//!   with the id `runs list --json` gives, as the prose says to (the
//!   architect's source read of e7f53fea, 8181428499, point 4).
//!
//! The config directory is the one the `case` block chooses on the system
//! the row runs on: so on macOS, where it is also the journal's directory,
//! the row holds that the page leaves it the user's alone (point 6 of
//! 8181741435).
//!
//! The client is Claude Code, whose one server is a testkit mock named
//! `github` with the README rule's tools; its token is a literal in the
//! client's config, which `init` moves to the secret store. The token
//! appears in no output, no log and no file of the run but the two that
//! hold it by design: `secrets.toml` and the client file's backup.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

use callgate_testkit::Revision;
use callgate_testkit::stdio::{Scenario, StdioMock};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};

/// The token in the client's config. `QSCANARY` is the part no encoding
/// but base64 changes.
const TOKEN: &str = "ghp_QSCANARY_7f3a9c1e5b2d4086";
const CANARY: &str = "QSCANARY";
/// The secret `init` makes of it: `<server>-<setting>`.
const SECRET: &str = "github-github-personal-access-token";
const LIMIT: Duration = Duration::from_secs(60);
/// `doctor`'s checks, in order.
const CHECKS: [&str; 6] = [
    "config",
    "sandbox",
    "servers",
    "secrets",
    "policy",
    "client_wiring",
];

/// One fenced block of the quickstart, with the `<!-- quickstart: … -->`
/// mark on the line before it, if it has one.
struct Block {
    lang: String,
    lines: Vec<String>,
    mark: Option<String>,
}

/// The system a row runs on, as the README's `doctor` mark names it.
fn this_system() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    }
}

/// The checks the `doctor` mark of `block` says print `warn` on `system`;
/// every other check prints `ok` (the architect's 8213041330 on #733: one
/// statement, which `cargo xtask quickstart` reads too). A block with no
/// `doctor` mark, or one that is not in the mark's form, fails the row.
fn doctor_warns(block: &Block, system: &str) -> Vec<String> {
    let mark = block
        .mark
        .as_deref()
        .filter(|mark| *mark == "doctor" || mark.starts_with("doctor "))
        .unwrap_or_else(|| {
            fail(
                "callgate doctor",
                "its block has no `doctor` mark saying what it prints",
                "",
            )
        });
    let mut warns = Vec::new();
    for part in mark.split_whitespace().skip(1) {
        let (named, checks) = part
            .split_once('=')
            .unwrap_or_else(|| fail("callgate doctor", "a `doctor` mark not in its form", mark));
        for check in checks.split(',') {
            let check = check
                .strip_prefix("warn:")
                .filter(|check| CHECKS.contains(check))
                .unwrap_or_else(|| {
                    fail(
                        "callgate doctor",
                        "a `doctor` mark not in its form, or naming a check doctor does not have",
                        mark,
                    )
                });
            if named == system {
                warns.push(check.to_owned());
            }
        }
    }
    warns
}

/// The fenced blocks of README.md's `## Quickstart` section, in order.
fn quickstart() -> Vec<Block> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../README.md");
    let readme = std::fs::read_to_string(&path).expect("README.md");
    let start = readme
        .find("\n## Quickstart\n")
        .expect("README.md has a `## Quickstart` section");
    let section = &readme[start + 1..];
    let end = section[1..]
        .find("\n## ")
        .map_or(section.len(), |at| at + 1);
    let mut blocks = Vec::new();
    let mut mark = None;
    let mut lines = section[..end].lines();
    while let Some(line) = lines.next() {
        let Some(lang) = line.trim().strip_prefix("```") else {
            mark = line
                .trim()
                .strip_prefix("<!-- quickstart:")
                .and_then(|rest| rest.strip_suffix("-->"))
                .map(|rest| rest.trim().to_owned());
            continue;
        };
        let mut body = Vec::new();
        for line in lines.by_ref() {
            if line.trim() == "```" {
                break;
            }
            body.push(line.to_owned());
        }
        blocks.push(Block {
            lang: lang.trim().to_owned(),
            lines: body,
            mark: mark.take(),
        });
    }
    blocks
}

/// The scratch machine: a HOME, a working directory outside it, and the
/// client's server.
struct Machine {
    home: PathBuf,
    cwd: PathBuf,
    path: String,
    /// The umask every step runs with, when not the test's own (#299).
    umask: Option<u32>,
    /// Every output of the run, by step, for the secret scan.
    outputs: Vec<(String, String)>,
    _dir: tempfile::TempDir,
    _mock: StdioMock,
}

impl Machine {
    fn new() -> Machine {
        Self::with_umask(None)
    }

    /// A machine whose shell, and the client entry it starts, run with
    /// `umask` (#299: a group-writable umask still gives private files).
    fn with_umask(umask: Option<u32>) -> Machine {
        let dir = tempfile::tempdir().expect("scratch");
        let home = dir.path().join("home");
        let cwd = dir.path().join("work");
        std::fs::create_dir_all(&home).expect("home");
        std::fs::create_dir_all(&cwd).expect("work");
        let mock = StdioMock::new(
            &Scenario::from_json(
                &json!({
                    "name": "github",
                    "tools": [
                        {"name": "list_issues", "description": "Lists issues.",
                         "inputSchema": {"type": "object"}},
                        {"name": "get_issue", "description": "Gets one issue.",
                         "inputSchema": {"type": "object"}}
                    ],
                    // A server that hands its token back: the answer the
                    // model gets is redacted.
                    "responses": {"list_issues": {"env": "GITHUB_PERSONAL_ACCESS_TOKEN"},
                                  "get_issue": {"text": "issue 7"}}
                })
                .to_string(),
            )
            .expect("the github scenario"),
        );
        let client = json!({"mcpServers": {"github": {
            "command": mock.program().display().to_string(),
            "args": mock.args(),
            "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": TOKEN}}}});
        std::fs::write(
            home.join(".claude.json"),
            serde_json::to_vec_pretty(&client).expect("json"),
        )
        .expect("Claude Code's config");
        let bin = Path::new(env!("CARGO_BIN_EXE_callgate"))
            .parent()
            .expect("the binaries' directory")
            .display()
            .to_string();
        Machine {
            home,
            cwd,
            path: format!("{bin}:/usr/bin:/bin"),
            umask,
            outputs: Vec::new(),
            _dir: dir,
            _mock: mock,
        }
    }

    /// The config directory the README's `case` block chooses on this
    /// system.
    fn dir(&self) -> PathBuf {
        if cfg!(target_os = "macos") {
            self.home.join("Library/Application Support/callgate")
        } else {
            self.home.join(".config/callgate")
        }
    }

    /// callgate's data directory, where the journal is: on macOS the config
    /// directory itself.
    fn data(&self) -> PathBuf {
        if cfg!(target_os = "macos") {
            self.dir()
        } else {
            self.home.join(".local/share/callgate")
        }
    }

    /// `~/` or `"$dir/…"` in a README path, on this machine.
    fn expand(&self, path: &str) -> PathBuf {
        let path = path.trim_matches('"');
        if let Some(rest) = path.strip_prefix("$dir/") {
            return self.dir().join(rest);
        }
        match path.strip_prefix("~/") {
            Some(rest) => self.home.join(rest),
            None => PathBuf::from(path),
        }
    }

    /// `line` through `sh -c`, as a user's shell runs it.
    fn sh(&mut self, line: &str) -> Output {
        let run = match self.umask {
            Some(umask) => format!("umask {umask:03o}; {line}"),
            None => line.to_owned(),
        };
        let output = Command::new("sh")
            .arg("-c")
            .arg(&run)
            .current_dir(&self.cwd)
            .env_clear()
            .env("HOME", &self.home)
            .env("TMPDIR", &self.home)
            .env("PATH", &self.path)
            .env("dir", self.dir())
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|e| panic!("cannot run `{line}`: {e}"));
        self.outputs.push((
            line.to_owned(),
            format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            ),
        ));
        output
    }

    /// `line` (or the `--json` form derived from it), which must exit
    /// `code`; its stdout.
    fn step(&mut self, line: &str, code: i32) -> String {
        let output = self.sh(line);
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(
            output.status.code(),
            Some(code),
            "README step `{line}`: exit {:?}, not {code}\nstdout:\n{stdout}\nstderr:\n{stderr}",
            output.status.code()
        );
        stdout
    }

    /// `line`'s `--json` form, parsed.
    fn json(&mut self, line: &str, command: &str) -> Value {
        let json_line = line.replacen(command, &format!("{command} --json"), 1);
        let stdout = self.step(&json_line, 0);
        serde_json::from_str(&stdout).unwrap_or_else(|e| {
            panic!("README step `{json_line}`: not one JSON document ({e}):\n{stdout}")
        })
    }
}

/// A block's commands: each line, but a `case … esac`, a `for … done` and
/// a here-document (`<<'EOF'` to `EOF`) each as one command.
fn commands(lines: &[String]) -> Vec<String> {
    let mut commands = Vec::new();
    let mut lines = lines.iter();
    while let Some(line) = lines.next() {
        let end = if line.trim_start().starts_with("case ") {
            Some("esac")
        } else if line.trim_start().starts_with("for ") {
            Some("done")
        } else if line.contains("<<'EOF'") {
            Some("EOF")
        } else {
            None
        };
        let Some(end) = end else {
            commands.push(line.clone());
            continue;
        };
        let mut command = line.clone();
        for next in lines.by_ref() {
            command.push('\n');
            command.push_str(next);
            if next.trim() == end {
                break;
            }
        }
        commands.push(command);
    }
    commands
}

/// The value after `--config` in an `init` line.
fn config_of(line: &str) -> Option<&str> {
    let mut words = line.split_whitespace();
    words.find(|w| *w == "--config")?;
    words.next()
}

/// `value`'s keys, sorted.
fn keys(value: &Value) -> Vec<&str> {
    let mut keys: Vec<&str> = value
        .as_object()
        .map(|o| o.keys().map(String::as_str).collect())
        .unwrap_or_default();
    keys.sort_unstable();
    keys
}

/// A step's check failed: name the step.
fn fail(step: &str, what: &str, output: &str) -> ! {
    panic!("README step `{step}`: {what}\n{output}")
}

/// Standard base64, padded.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            if i <= chunk.len() {
                out.push(char::from(ALPHABET[((n >> shift) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Every file under `dir`.
fn files(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => stack.push(path),
                Ok(kind) if kind.is_file() => found.push(path),
                _ => {}
            }
        }
    }
    found
}

/// The client entry `init` wrote in `~/.claude.json`, started as Claude
/// Code starts it; `call_tool` on `github.list_issues` through it. Returns
/// the tools it lists and the answer.
async fn call_through_the_client_entry(machine: &mut Machine) -> (Vec<String>, Value) {
    let client: Value = serde_json::from_slice(
        &std::fs::read(machine.home.join(".claude.json")).expect("~/.claude.json"),
    )
    .expect("~/.claude.json is JSON");
    let servers = client["mcpServers"]
        .as_object()
        .cloned()
        .unwrap_or_default();
    let names: Vec<&String> = servers.keys().collect();
    assert_eq!(
        names,
        ["callgate"],
        "after `init`, Claude Code runs callgate only: {client}"
    );
    let entry = &servers["callgate"];
    let command = entry["command"].as_str().expect("the entry's command");
    let args: Vec<&str> = entry["args"]
        .as_array()
        .expect("the entry's args")
        .iter()
        .map(|a| a.as_str().expect("a string argument"))
        .collect();
    let log = machine.home.join("..").join("client-serve.log");
    // With a umask, the entry starts through a shell that sets it first.
    let mut start = match machine.umask {
        Some(umask) => {
            let mut sh = tokio::process::Command::new("sh");
            sh.arg("-c")
                .arg(format!("umask {umask:03o}; exec \"$0\" \"$@\""))
                .arg(command)
                .args(&args);
            sh
        }
        None => {
            let mut entry = tokio::process::Command::new(command);
            entry.args(&args);
            entry
        }
    };
    let mut child = start
        .current_dir(&machine.cwd)
        .env_clear()
        .env("HOME", &machine.home)
        .env("TMPDIR", &machine.home)
        .env("PATH", &machine.path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(std::fs::File::create(&log).expect("the client's log"))
        .kill_on_drop(true)
        .spawn()
        .expect("start the client entry");
    let transport =
        IntoTransport::<RoleClient, std::io::Error, TransportAdapterAsyncRW>::into_transport((
            child.stdout.take().expect("stdout"),
            child.stdin.take().expect("stdin"),
        ));
    let session = tokio::time::timeout(
        LIMIT,
        rmcp::serve_client_with_lifecycle((), transport, Revision::V2026_07_28.lifecycle()),
    )
    .await
    .expect("the client entry answers the handshake in time")
    .unwrap_or_else(|e| {
        panic!(
            "the client entry `{command} {}`: no handshake ({e}):\n{}",
            args.join(" "),
            String::from_utf8_lossy(&std::fs::read(&log).unwrap_or_default())
        )
    });
    let mut tools: Vec<String> = tokio::time::timeout(LIMIT, session.list_all_tools())
        .await
        .expect("tools/list in time")
        .expect("tools/list")
        .into_iter()
        .map(|tool| tool.name.to_string())
        .collect();
    tools.sort();
    let mut arguments = serde_json::Map::new();
    arguments.insert("tool".into(), json!("github.list_issues"));
    arguments.insert("arguments".into(), json!({}));
    let answer = tokio::time::timeout(
        LIMIT,
        session.call_tool(CallToolRequestParams::new("call_tool").with_arguments(arguments)),
    )
    .await
    .expect("call_tool in time")
    .map(|result| serde_json::to_value(result).expect("json"))
    .unwrap_or_else(|e| json!({"rpc_error": e.to_string()}));
    drop(session);
    let _ = tokio::time::timeout(LIMIT, child.wait()).await;
    let log_text = String::from_utf8_lossy(&std::fs::read(&log).unwrap_or_default()).into_owned();
    machine
        .outputs
        .push(("the client entry's serve".to_owned(), log_text));
    machine
        .outputs
        .push(("the call's answer".to_owned(), answer.to_string()));
    (tools, answer)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dx_001_readme_quickstart_runs_as_written() {
    quickstart_runs(Machine::new()).await;
}

/// JRN-001 (#299, the architect's review): the README quickstart, run as
/// written under a group-writable umask, still passes `doctor`: callgate
/// makes its own directories and files private, whatever the umask.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn jrn_001_the_readme_quickstart_passes_doctor_under_umask_002() {
    use std::os::unix::fs::PermissionsExt;

    let machine = quickstart_runs(Machine::with_umask(Some(0o002))).await;
    let mode = |path: &Path| {
        std::fs::metadata(path)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
            .permissions()
            .mode()
            & 0o777
    };
    let data = machine.data();
    assert_eq!(mode(&data), 0o700, "{}", data.display());
    let journal = data.join("callgate-journal.db");
    assert_eq!(mode(&journal), 0o600, "{}", journal.display());
}

/// The quickstart's steps on `machine`, checked as DX-001 checks them; the
/// machine, for the caller to inspect.
async fn quickstart_runs(mut machine: Machine) -> Machine {
    let blocks = quickstart();
    let mut config: Option<PathBuf> = None;
    // What the quickstart has done, in order (criterion 1).
    let mut done: Vec<&str> = Vec::new();
    let mut not_run: Vec<String> = Vec::new();
    for block in &blocks {
        if block.lang != "sh" {
            continue;
        }
        // "init then lists the lines to add ... and stops; add them and run
        // it again" (the prose before the `--secrets file` block).
        if let Some(init) = block
            .lines
            .iter()
            .find(|l| l.starts_with("callgate init") && l.contains("--secrets file"))
        {
            let output = machine.sh(init);
            let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
            if output.status.code() != Some(1)
                || !stderr.contains("the `file` store needs these lines in")
                || !stderr.contains(&format!("\"{SECRET}\" = \"…\""))
                || !stderr.contains("\"callgate.journal-mac\"")
            {
                fail(
                    init,
                    "the first run does not stop with exit 1, listing the token's and the \
                     journal key's lines",
                    &stderr,
                );
            }
            let secrets_file = stderr
                .split("needs these lines in ")
                .nth(1)
                .and_then(|rest| rest.split(" (").next())
                .map(PathBuf::from)
                .unwrap_or_else(|| fail(init, "names no secrets file", &stderr));
            let secrets_dir = secrets_file.parent().expect("a directory");
            let made = !secrets_dir.exists();
            std::fs::create_dir_all(secrets_dir).expect("the secrets file's directory");
            let new = !secrets_file.exists();
            std::fs::write(&secrets_file, format!("\"{SECRET}\" = \"{TOKEN}\"\n"))
                .expect("the token's line");
            // A user's editor makes what it creates under the user's umask.
            #[cfg(unix)]
            if let Some(umask) = machine.umask {
                use std::os::unix::fs::PermissionsExt;
                let set = |path: &Path, mode: u32| {
                    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode & !umask))
                        .expect("the umask's mode");
                };
                if made {
                    set(secrets_dir, 0o777);
                }
                if new {
                    set(&secrets_file, 0o666);
                }
            }
            done.push("init --secrets file, first run");
        }
        for command in commands(&block.lines) {
            let line = command.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if line.starts_with("pipx install") || line.starts_with("cargo install") {
                not_run.push(format!("`{line}`: the binaries are this build's"));
                continue;
            }
            // "Add a rule": the README's here-document appends it to the
            // config `init` wrote.
            if line.starts_with("cat >>") && line.contains("[[rule]]") {
                machine.step(line, 0);
                done.push("rule");
                continue;
            }
            if let Some(path) = config_of(line).filter(|_| line.starts_with("callgate init")) {
                let path = machine.expand(path);
                if config.as_ref().is_some_and(|c| *c != path) {
                    fail(line, "names another config than the steps before it", "");
                }
                config = Some(path);
            }
            let config_path = config.clone().unwrap_or_default();
            let shown = config_path.display().to_string();
            let claude = machine.home.join(".claude.json").display().to_string();
            if line.starts_with("callgate init")
                && !line.contains("--dry-run")
                && !line.contains("--secrets")
                && !line.contains("--undo")
            {
                not_run.push(format!(
                    "`{line}`: the keychain path; this machine has no keychain"
                ));
                continue;
            }
            if line.starts_with("callgate init") && line.contains("--dry-run") {
                let stdout = machine.step(line, 0);
                for part in [
                    format!("would write: {shown}"),
                    format!("would change: {claude} (after a backup)"),
                    format!("secrets: GITHUB_PERSONAL_ACCESS_TOKEN as {SECRET}"),
                ] {
                    if !stdout.contains(&part) {
                        fail(line, &format!("no `{part}`"), &stdout);
                    }
                }
                let plan = machine.json(line, "callgate init");
                if keys(&plan) != ["config", "dry_run", "files", "secrets", "servers"]
                    || plan["dry_run"] != true
                    || plan["secrets"]["names"] != json!([SECRET])
                    || plan["files"][0]["backup"] != Value::Null
                    || plan["servers"][0]["name"] != "github"
                {
                    fail(line, "its --json form", &plan.to_string());
                }
                done.push("init --dry-run");
                continue;
            }
            if line.starts_with("callgate init") && line.contains("--secrets file") {
                let stdout = machine.step(line, 0);
                for part in [
                    format!("wrote: {shown}"),
                    format!("uses 1 secret(s) in the `file` store: {SECRET}"),
                    format!("rewired: {claude} (backup: "),
                ] {
                    if !stdout.contains(&part) {
                        fail(line, &format!("no `{part}`"), &stdout);
                    }
                }
                done.push("init --secrets file");
                continue;
            }
            if line.starts_with("callgate check") {
                let stdout = machine.step(line, 0);
                let ok = format!("{shown}: ok (1 server, 0 rules)\n");
                if stdout != ok {
                    fail(line, &format!("not `{}`", ok.trim_end()), &stdout);
                }
                let report = machine.json(line, "callgate check");
                if keys(&report)
                    != [
                        "errors", "file", "presets", "rules", "servers", "valid", "warnings",
                    ]
                    || report["valid"] != true
                    || report["servers"] != 1
                {
                    fail(line, "its --json form", &report.to_string());
                }
                done.push("check");
                continue;
            }
            if line.starts_with("callgate doctor") {
                // What the README's `doctor` mark says this system prints:
                // `warn` for the checks it names, `ok` for the others.
                let warns = doctor_warns(block, this_system());
                let said = |check: &str| {
                    if warns.iter().any(|w| w == check) {
                        "warn"
                    } else {
                        "ok"
                    }
                };
                let stdout = machine.step(line, 0);
                let lines: Vec<&str> = stdout.lines().filter(|l| !l.starts_with(' ')).collect();
                let names: Vec<&str> = lines
                    .iter()
                    .filter_map(|l| l.split_whitespace().nth(1))
                    .collect();
                let statuses: Vec<&str> = lines
                    .iter()
                    .filter_map(|l| l.split_whitespace().next())
                    .collect();
                let wanted: Vec<&str> = CHECKS.iter().map(|check| said(check)).collect();
                if names != CHECKS || statuses != wanted {
                    fail(
                        line,
                        &format!(
                            "not the six lines the README's `doctor` mark says {}: {wanted:?}",
                            this_system()
                        ),
                        &stdout,
                    );
                }
                if !stdout.contains(&format!("{shown}: 1 server, 0 rules")) {
                    fail(
                        line,
                        "does not find the config in the user config directory",
                        &stdout,
                    );
                }
                let report = machine.json(line, "callgate doctor");
                let checks = report["checks"].as_array().cloned().unwrap_or_default();
                let named: Vec<&str> = checks.iter().filter_map(|c| c["name"].as_str()).collect();
                if keys(&report) != ["checks"]
                    || named != CHECKS
                    || !checks.iter().all(|c| {
                        c["status"] == said(c["name"].as_str().unwrap_or_default())
                            && keys(c).iter().all(|k| {
                                ["details", "fix", "message", "name", "status"].contains(k)
                            })
                    })
                {
                    fail(line, "its --json form", &report.to_string());
                }
                done.push("doctor");
                continue;
            }
            if line.starts_with("callgate runs") {
                if !done.contains(&"call") {
                    // "Restart the client": one call through the entry.
                    let (tools, answer) = call_through_the_client_entry(&mut machine).await;
                    // `init`'s config sends approval requests in code mode,
                    // so `resume_run` is offered too (Q4 on #280).
                    if tools
                        != [
                            "call_tool",
                            "execute_code",
                            "get_tool",
                            "resume_run",
                            "search_tools",
                        ]
                    {
                        fail(
                            "4. Use it",
                            "the client does not see callgate's four tools and `resume_run`",
                            &tools.join(", "),
                        );
                    }
                    let text = answer.to_string();
                    if answer["isError"] == true
                        || answer.get("rpc_error").is_some()
                        || !text.contains(&format!("[REDACTED:{SECRET}]"))
                    {
                        fail(
                            "4. Use it",
                            "`call_tool` on github.list_issues is not allowed by the README's \
                             rule, or its answer is not redacted",
                            &text,
                        );
                    }
                    // The rule is in the config `check` reads.
                    let recheck = machine.step(&format!("callgate check '{shown}'"), 0);
                    if !recheck.contains("ok (1 server, 1 rule)") {
                        fail(
                            "cat >> … [[rule]]",
                            "the rule is not in the config",
                            &recheck,
                        );
                    }
                    done.push("call");
                }
                if line.starts_with("callgate runs list") {
                    let stdout = machine.step(line, 0);
                    let rows: Vec<&str> = stdout.lines().collect();
                    // A `call_tool` call is a run of mode `direct`.
                    let header = [
                        "RUN",
                        "STARTED (UTC)",
                        "CLIENT",
                        "MODE",
                        "STATUS",
                        "CALLS",
                        "DURATION",
                    ];
                    if rows.len() != 2
                        || !header.iter().all(|column| rows[0].contains(column))
                        || !rows[1].starts_with("run_")
                        || !rows[1].contains(" direct ")
                        || !rows[1].contains(" ok ")
                    {
                        fail(
                            line,
                            "not the header and one `direct` run that is `ok`",
                            &stdout,
                        );
                    }
                    let list = machine.json(line, "callgate runs list");
                    let run = &list["runs"][0];
                    if keys(&list) != ["runs"]
                        || keys(run)
                            != [
                                "calls",
                                "client",
                                "conversation_id",
                                "denials",
                                "duration_ms",
                                "id",
                                "mode",
                                "started_at",
                                "status",
                            ]
                        || run["calls"] != 1
                        || run["status"] != "ok"
                        || run["mode"] != "direct"
                    {
                        fail(line, "its --json form", &list.to_string());
                    }
                    done.push("runs list");
                    continue;
                }
            }
            // Any other line (the journal key's `printf`, `chmod`) must
            // succeed as written.
            machine.step(line, 0);
        }
    }

    // "`callgate runs show <ID>` shows one run, call by call": the prose
    // after the last block, run with the id `runs list --json` gives.
    let readme =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../README.md"))
            .expect("README.md");
    let line = "callgate runs show <ID>";
    if !readme.contains(&format!("`{line}`")) {
        fail(line, "the README no longer names it", "");
    }
    let list = machine.json("callgate runs list", "callgate runs list");
    let id = list["runs"][0]["id"]
        .as_str()
        .unwrap_or_else(|| fail(line, "no run to show", &list.to_string()))
        .to_owned();
    let line = line.replace("<ID>", &id);
    let stdout = machine.step(&line, 0);
    if !stdout.contains("github.list_issues") || !stdout.contains("allow") {
        fail(&line, "does not show the allowed call", &stdout);
    }
    let show = machine.json(&line, "callgate runs show");
    let call = &show["calls"][0];
    if keys(&show) != ["calls", "chain", "output", "run"]
        || call["tool"] != "github.list_issues"
        || call["decision"]["verdict"] != "allow"
        || call["decision"]["rules"] != json!(["read-issues"])
    {
        fail(&line, "its --json form", &show.to_string());
    }
    done.push("runs show");

    // Criterion 1: every step is in the README, in this order.
    let wanted = [
        "init --dry-run",
        "init --secrets file, first run",
        "init --secrets file",
        "check",
        "doctor",
        "rule",
        "call",
        "runs list",
        "runs show",
    ];
    assert_eq!(
        done, wanted,
        "the quickstart's steps, in order (not run: {not_run:?})"
    );

    // Criterion 3: the token is in no output and no file of the run but
    // secrets.toml and the client file's backup.
    let mut leaks = Vec::new();
    let forms = [
        TOKEN.to_owned(),
        CANARY.to_owned(),
        base64(TOKEN.as_bytes()),
        base64(TOKEN.as_bytes()).trim_end_matches('=').to_owned(),
    ];
    for (what, text) in &machine.outputs {
        if forms.iter().any(|form| text.contains(form.as_str())) {
            leaks.push(format!("the output of `{what}`"));
        }
    }
    for file in files(&machine.home) {
        let name = file.file_name().map(|n| n.to_string_lossy().into_owned());
        let by_design = name.as_deref() == Some("secrets.toml")
            || name
                .as_deref()
                .is_some_and(|n| n.contains(".callgate-") && n.ends_with(".bak"));
        let bytes = std::fs::read(&file).unwrap_or_default();
        let holds = forms
            .iter()
            .any(|form| bytes.windows(form.len()).any(|w| w == form.as_bytes()));
        if holds && !by_design {
            leaks.push(file.display().to_string());
        }
    }
    let journal = machine.data().join("callgate-journal.db");
    assert!(journal.exists(), "no journal at {}", journal.display());
    assert!(leaks.is_empty(), "the token is in:\n{}", leaks.join("\n"));
    machine
}

/// #733 (8213041330, point 1): the README says in words what `doctor`
/// prints on each system, as its `doctor` mark does: after the block, the
/// words that begin "On Linux" and those that begin "On macOS" each say
/// "`warn` for `<check>`" for exactly the checks the mark names for that
/// system (8213893075, point 4).
#[test]
fn dx_003_the_readme_says_what_doctor_prints_on_each_system() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../README.md");
    let readme = std::fs::read_to_string(&path).expect("README.md");
    let blocks = quickstart();
    let block = blocks
        .iter()
        .find(|b| b.lines.iter().any(|l| l.trim() == "callgate doctor"))
        .expect("a block runs `callgate doctor`");
    let doctor = block.lines.join("\n");
    let after = &readme[readme.find(&doctor).expect("the block") + doctor.len()..];
    let prose = after
        .split_once("\n**")
        .map_or(after, |(prose, _)| prose)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    // Each system's own words: from "On Linux" or "On macOS" to the other's
    // (8213893075, point 4). They say `warn` for exactly the checks the
    // mark names for that system.
    let systems = [("linux", "On Linux"), ("macos", "On macOS")];
    for (system, opening) in systems {
        let at = prose
            .find(opening)
            .unwrap_or_else(|| panic!("the README has no words beginning {opening:?}: {prose}"));
        let own = &prose[at..];
        let own = systems
            .iter()
            .filter(|(_, other)| *other != opening)
            .filter_map(|(_, other)| own.find(other))
            .min()
            .map_or(own, |end| &own[..end]);
        let mut said: Vec<&str> = own
            .split("`warn` for `")
            .skip(1)
            .map(|rest| rest.split('`').next().unwrap_or_default())
            .collect();
        said.sort_unstable();
        let mut marked = doctor_warns(block, system);
        marked.sort_unstable();
        assert_eq!(
            said, marked,
            "the README's words {opening:?} say `warn` for {said:?}, and its mark for {marked:?}: {own}"
        );
    }
}

/// #733 (8213893075, point 2): `cargo xtask quickstart` holds `doctor` to
/// the same six checks, in the same order, as these rows: its
/// `DOCTOR_CHECKS` is `CHECKS`.
#[test]
fn dx_003_the_runner_and_the_readme_rows_hold_doctor_to_the_same_six_checks() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../xtask/src/quickstart.rs");
    let source = std::fs::read_to_string(&path).expect("xtask/src/quickstart.rs");
    let start = source
        .find("const DOCTOR_CHECKS: [&str; 6] = [")
        .expect("the runner's list of doctor's checks, DOCTOR_CHECKS");
    let list = &source[start..];
    let list = &list[list.find('[').expect("[") + 1..];
    let list = &list[list.find('[').expect("[") + 1..list.find("];").expect("];")];
    let runner: Vec<&str> = list
        .split(',')
        .map(|item| item.trim().trim_matches('"'))
        .filter(|item| !item.is_empty())
        .collect();
    assert_eq!(
        runner, CHECKS,
        "the runner's DOCTOR_CHECKS and these rows' CHECKS"
    );
}

/// #733 (8214176345, point 1): a `doctor` mark that names a check `doctor`
/// does not have fails the README rows, on every system.
#[test]
fn dx_003_a_readme_doctor_mark_naming_a_check_doctor_does_not_have_fails() {
    for system in ["linux", "macos"] {
        let block = Block {
            lang: "sh".to_owned(),
            lines: vec!["callgate doctor".to_owned()],
            mark: Some("doctor macos=warn:sandbx".to_owned()),
        };
        let read = std::panic::catch_unwind(|| doctor_warns(&block, system));
        assert!(read.is_err(), "the mark's `sandbx` was taken on {system}");
    }
}
