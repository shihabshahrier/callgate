//! `cargo xtask quickstart` (DX-003, #693, criterion 4): the README's
//! quickstart, run from the built site's page, as a reader runs it.
//!
//! - It reads the page (`quickstart.html`) with html5ever's tokenizer and
//!   takes its shell blocks (`<code class="language-sh">`) in order. An HTML
//!   comment `<!-- quickstart: secrets=keychain -->` or `secrets=file` before
//!   a block keeps it for that secret store only, and `<!-- quickstart:
//!   client -->` marks where the reader's client makes its first call.
//! - It makes an empty temporary `HOME`, and a Claude Code config there
//!   (`~/.claude.json`) that names one server, `github`: the test kit's mock
//!   (`--mock`), which lists `list_issues` and `get_issue` and answers `ok`.
//! - It runs the blocks with `bash -eE`, so they share their variables, in
//!   that `HOME`, with `$HOME/.local/bin` first on the `PATH` (where pipx
//!   puts `callgate`). With `--wheels <dir>`, pip installs from that
//!   directory only (`PIP_NO_INDEX`, `PIP_FIND_LINKS`): the page's own
//!   `pipx install callgate-mcp` takes the release build's wheel, and
//!   nothing is compiled or downloaded. pipx's own first run builds its
//!   shared libraries and upgrades pip in them, so before the timed part
//!   pip, setuptools and wheel are downloaded into that directory too: the
//!   time to download is not the quickstart's.
//! - At the `client` mark it plays the client: it starts the `callgate`
//!   entry `init` wrote into `~/.claude.json`, and calls `github.get_issue`
//!   through `call_tool`; the answer must be the mock's `ok`. The blocks
//!   after it then run, and the last one's output must show that run.
//! - It prints how long the install block took, and the time from the first
//!   command to the client's answer, and fails past `--limit-s` (60).

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant};

use html5ever::TokenizerResult;
use html5ever::tendril::StrTendril;
use html5ever::tokenizer::states::RawKind;
use html5ever::tokenizer::{
    BufferQueue, TagKind, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts,
};

/// The quickstart's limit, from the first command to the client's answer.
const LIMIT_S: u64 = 60;
/// How long the client waits for callgate's answer to one request.
const ANSWER_S: u64 = 60;

/// One shell block of the page, with the mark before it.
#[derive(Debug, Clone, PartialEq)]
pub struct Block {
    pub mark: Option<String>,
    pub code: String,
}

#[derive(Default)]
struct Blocks {
    found: std::cell::RefCell<Vec<Block>>,
    mark: std::cell::RefCell<Option<String>>,
    /// The text of the shell block being read, if one is.
    open: std::cell::RefCell<Option<String>>,
    in_pre: std::cell::Cell<bool>,
}

impl TokenSink for Blocks {
    type Handle = ();

    fn process_token(&self, token: Token, _line: u64) -> TokenSinkResult<()> {
        match token {
            Token::CommentToken(text) => {
                if let Some(mark) = text.trim().strip_prefix("quickstart:") {
                    *self.mark.borrow_mut() = Some(mark.trim().to_string());
                }
            }
            Token::TagToken(tag) => {
                let name: &str = &tag.name;
                match (tag.kind, name) {
                    (TagKind::StartTag, "pre") => self.in_pre.set(true),
                    (TagKind::EndTag, "pre") => self.in_pre.set(false),
                    (TagKind::StartTag, "code") if self.in_pre.get() => {
                        let shell = tag.attrs.iter().any(|a| {
                            let local: &str = &a.name.local;
                            local == "class"
                                && a.value.split_whitespace().any(|c| c == "language-sh")
                        });
                        if shell {
                            *self.open.borrow_mut() = Some(String::new());
                        }
                    }
                    (TagKind::EndTag, "code") => {
                        if let Some(code) = self.open.borrow_mut().take() {
                            let mark = self.mark.borrow_mut().take();
                            self.found.borrow_mut().push(Block { mark, code });
                        }
                    }
                    (TagKind::StartTag, "script") => {
                        return TokenSinkResult::RawData(RawKind::ScriptData);
                    }
                    (TagKind::StartTag, "style") => {
                        return TokenSinkResult::RawData(RawKind::Rawtext);
                    }
                    (TagKind::StartTag, "title" | "textarea") => {
                        return TokenSinkResult::RawData(RawKind::Rcdata);
                    }
                    _ => {}
                }
            }
            Token::CharacterTokens(text) => {
                if let Some(code) = self.open.borrow_mut().as_mut() {
                    code.push_str(&text);
                }
            }
            _ => {}
        }
        TokenSinkResult::Continue
    }
}

/// The page's shell blocks, in order, each with the mark before it.
pub fn blocks(html: &str) -> Vec<Block> {
    let tokenizer = Tokenizer::new(Blocks::default(), TokenizerOpts::default());
    let input = BufferQueue::default();
    input.push_back(StrTendril::from_slice(html));
    while let TokenizerResult::Script(()) = tokenizer.feed(&input) {}
    tokenizer.end();
    tokenizer.sink.found.into_inner()
}

/// What runs, in order: the install block, the blocks up to the client's
/// call, and the blocks after it. A block marked for another secret store
/// is left out.
#[derive(Debug, PartialEq)]
pub struct Plan {
    pub install: String,
    pub before: Vec<String>,
    pub after: Vec<String>,
}

/// What the page says `doctor` prints, from the `doctor` mark on the block
/// that runs it: `<!-- quickstart: doctor macos=warn:sandbox -->` says that
/// on macOS `sandbox` prints `warn`, and that every other check, and every
/// check on a system the mark does not name, prints `ok` (the architect's
/// 8213041330 on #733: one statement, which the README's rows read too).
#[derive(Debug, PartialEq)]
pub struct Doctor {
    /// The marked block's place in `Plan::before`.
    pub at: usize,
    /// Each system the mark names, with a check that prints `warn` there.
    pub warn: Vec<(String, String)>,
}

/// The systems a `doctor` mark may name.
const SYSTEMS: [&str; 2] = ["linux", "macos"];

/// `doctor`'s six checks, in the order it prints them. The README rows
/// hold `doctor` to the same list (`CHECKS` in
/// `crates/callgate-cli/tests/it/readme.rs`), and a row there holds the
/// two equal (the architect's 8213893075 on #733, point 2).
const DOCTOR_CHECKS: [&str; 6] = [
    "config",
    "sandbox",
    "servers",
    "secrets",
    "policy",
    "client_wiring",
];

/// The `warn` entries of the `doctor` mark `mark`, or why it is not in the
/// mark's form.
fn doctor_mark(mark: &str) -> Result<Vec<(String, String)>, String> {
    let wrong = |why: &str| format!("the doctor mark {mark:?} is not in its form: {why}");
    let mut warn: Vec<(String, String)> = Vec::new();
    let mut named = Vec::new();
    for part in mark.split_whitespace().skip(1) {
        let (system, checks) = part
            .split_once('=')
            .ok_or_else(|| wrong("each part is <system>=warn:<check>,..."))?;
        if !SYSTEMS.contains(&system) {
            return Err(wrong(&format!("{system:?} is not linux or macos")));
        }
        if named.contains(&system) {
            return Err(wrong(&format!("it names {system} twice")));
        }
        named.push(system);
        for entry in checks.split(',') {
            let check = entry
                .strip_prefix("warn:")
                .ok_or_else(|| wrong(&format!("{entry:?} is not warn:<check>")))?;
            // On every system, whichever it names (8214176345, point 1).
            if !DOCTOR_CHECKS.contains(&check) {
                return Err(wrong(&format!(
                    "{check:?} is not one of doctor's six checks ({})",
                    DOCTOR_CHECKS.join(", ")
                )));
            }
            let pair = (system.to_owned(), check.to_owned());
            if warn.contains(&pair) {
                return Err(wrong(&format!("it names {check} twice for {system}")));
            }
            warn.push(pair);
        }
    }
    Ok(warn)
}

/// [`read`]'s plan alone, as the rows read it.
#[cfg(test)]
pub fn plan(blocks: &[Block], secrets: &str) -> Result<Plan, String> {
    read(blocks, secrets).map(|(plan, _)| plan)
}

/// The plan of `blocks` for the store `secrets`, and what its `doctor`
/// mark says, if it has one.
fn read(blocks: &[Block], secrets: &str) -> Result<(Plan, Option<Doctor>), String> {
    let mut kept = Vec::new();
    let mut client_at = None;
    let mut doctor: Option<(usize, Vec<(String, String)>)> = None;
    for block in blocks {
        let marked = block
            .mark
            .as_deref()
            .is_some_and(|mark| mark == "doctor" || mark.starts_with("doctor "));
        // The word doctor anywhere in the block, however callgate is
        // started (8214176345, point 2).
        let runs_doctor = block.code.match_indices("doctor").any(|(at, word)| {
            let part = |c: char| c.is_alphanumeric() || c == '_';
            !block.code[..at].chars().next_back().is_some_and(part)
                && !block.code[at + word.len()..]
                    .chars()
                    .next()
                    .is_some_and(part)
        });
        if runs_doctor && !marked {
            return Err(
                "the page runs `callgate doctor` in a block without the doctor mark, \
                        which says what doctor prints on each system"
                    .into(),
            );
        }
        match block.mark.as_deref() {
            None => kept.push(block.code.clone()),
            Some("client") => {
                if client_at.replace(kept.len()).is_some() {
                    return Err("the page marks the client's call twice".into());
                }
                kept.push(block.code.clone());
            }
            Some(mark) if mark == "doctor" || mark.starts_with("doctor ") => {
                let warn = doctor_mark(mark)?;
                if doctor.replace((kept.len(), warn)).is_some() {
                    return Err("the page has the doctor mark twice".into());
                }
                if client_at.is_some() {
                    return Err("the page has the doctor mark after the client's call".into());
                }
                kept.push(block.code.clone());
            }
            Some(mark) => match mark.strip_prefix("secrets=") {
                Some(store) if store == secrets => kept.push(block.code.clone()),
                Some("keychain" | "file") => {}
                _ => return Err(format!("the page has a mark it does not know: {mark:?}")),
            },
        }
    }
    let client_at = client_at.ok_or("the page does not mark the client's call")?;
    if client_at == 0 || kept.is_empty() {
        return Err("the page has no install block before the client's call".into());
    }
    let doctor = match doctor {
        Some((0, _)) => return Err("the page has the doctor mark on its install block".into()),
        Some((at, warn)) => Some(Doctor { at: at - 1, warn }),
        None => None,
    };
    let mut kept = kept.into_iter();
    let install = kept.next().unwrap_or_default();
    let before: Vec<String> = kept.by_ref().take(client_at - 1).collect();
    let after: Vec<String> = kept.collect();
    if after.is_empty() {
        return Err("the page has no block after the client's call to show the run".into());
    }
    Ok((
        Plan {
            install,
            before,
            after,
        },
        doctor,
    ))
}

/// The system the runner runs on, as a `doctor` mark names it.
fn system() -> Result<&'static str, String> {
    if cfg!(target_os = "macos") {
        Ok("macos")
    } else if cfg!(target_os = "linux") {
        Ok("linux")
    } else {
        Err("the quickstart runs on Linux and macOS".into())
    }
}

/// The lines the runner prints around the doctor block's output, so that
/// its output can be read from the blocks', which run in one shell.
const DOCTOR_BEGINS: &str = "quickstart: the doctor block begins";
const DOCTOR_ENDS: &str = "quickstart: the doctor block ends";

/// `block` with [`DOCTOR_BEGINS`] and [`DOCTOR_ENDS`] printed around it.
fn bracketed(block: &str) -> String {
    let end = if block.ends_with('\n') { "" } else { "\n" };
    format!("echo '{DOCTOR_BEGINS}'\n{block}{end}echo '{DOCTOR_ENDS}'\n")
}

/// A line in `doctor`'s form: a word in its status column, at least two
/// spaces, and a check's name. Any word counts as a status, so a status
/// the runner does not know is held to the page, not passed over.
fn doctor_line(line: &str) -> Option<(&str, &str)> {
    let status = line.bytes().take_while(u8::is_ascii_lowercase).count();
    if status == 0 {
        return None;
    }
    let (status, rest) = line.split_at(status);
    let gap = rest.bytes().take_while(|b| *b == b' ').count();
    if gap < 2 {
        return None;
    }
    let check = rest[gap..].split_whitespace().next()?;
    check
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b == b'_')
        .then_some((status, check))
}

/// The doctor block's lines in `stdout` held to `doctor`'s six checks and
/// to what the page says for `system`: one line for each of
/// [`DOCTOR_CHECKS`], once, in its order, `warn` for each check the mark
/// names there and `ok` for every other (8213893075, point 1).
fn doctor_says(doctor: &Doctor, system: &str, stdout: &str) -> Result<(), String> {
    let block = stdout
        .split_once(DOCTOR_BEGINS)
        .and_then(|(_, rest)| rest.split_once(DOCTOR_ENDS))
        .map(|(block, _)| block)
        .ok_or("the doctor block's output was not found")?;
    let lines: Vec<(&str, &str)> = block.lines().filter_map(doctor_line).collect();
    if lines.is_empty() {
        return Err("the block the page marks `doctor` prints no line of doctor's".into());
    }
    if let Some((_, check)) = lines.iter().find(|(_, c)| !DOCTOR_CHECKS.contains(c)) {
        return Err(format!(
            "doctor printed a line for `{check}`, and `{check}` is not one of doctor's six \
             checks ({})",
            DOCTOR_CHECKS.join(", ")
        ));
    }
    for check in DOCTOR_CHECKS {
        match lines.iter().filter(|(_, c)| *c == check).count() {
            0 => {
                return Err(format!(
                    "doctor printed no line for `{check}`, one of its six checks"
                ));
            }
            1 => {}
            _ => return Err(format!("doctor printed `{check}` twice")),
        }
    }
    let names: Vec<&str> = lines.iter().map(|(_, check)| *check).collect();
    if names != DOCTOR_CHECKS {
        return Err(format!(
            "doctor printed its checks as {names:?}, not in doctor's order {DOCTOR_CHECKS:?}"
        ));
    }
    let warns: Vec<&str> = doctor
        .warn
        .iter()
        .filter(|(named, _)| named == system)
        .map(|(_, check)| check.as_str())
        .collect();
    for (status, check) in &lines {
        let said = if warns.contains(check) { "warn" } else { "ok" };
        if *status != said {
            return Err(format!(
                "doctor printed `{status}` for `{check}` on {system}, and the page says `{said}`"
            ));
        }
    }
    Ok(())
}

/// `blocks` as one script for `bash -eE`, which names the block that fails.
fn script(blocks: &[String], first: usize) -> String {
    let mut out = String::from(
        "set -eE -o pipefail\n\
         trap 'echo \"quickstart: block $__quickstart_block failed\" >&2' ERR\n",
    );
    for (index, block) in blocks.iter().enumerate() {
        out.push_str(&format!("__quickstart_block={}\n", first + index));
        out.push_str(block);
        if !block.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

struct Run<'a> {
    home: &'a Path,
    wheels: Option<&'a Path>,
}

impl Run<'_> {
    fn bash(&self, blocks: &[String], first: usize) -> Result<String, String> {
        let path = format!(
            "{}:{}",
            self.home.join(".local/bin").display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let mut command = Command::new("bash");
        command
            .arg("-c")
            .arg(script(blocks, first))
            .current_dir(self.home)
            .env_clear()
            .env("HOME", self.home)
            .env("PATH", path)
            .env("LANG", "C.UTF-8")
            .env("TMPDIR", self.home.join("tmp"));
        if let Some(wheels) = self.wheels {
            command
                .env("PIP_NO_INDEX", "1")
                .env("PIP_FIND_LINKS", wheels);
        }
        let output = command.output().map_err(|e| format!("bash: {e}"))?;
        let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
        print!("{stdout}");
        eprint!("{stderr}");
        if output.status.success() {
            Ok(stdout)
        } else {
            // bash 3.2 (macOS) may print nothing from its ERR trap.
            let failed = stderr
                .lines()
                .rev()
                .find(|line| line.starts_with("quickstart: block"))
                .map_or_else(
                    || match blocks.len() {
                        1 => format!("quickstart: block {first} failed"),
                        n => format!(
                            "quickstart: one of blocks {first} to {} failed",
                            first + n - 1
                        ),
                    },
                    str::to_string,
                );
            Err(format!("{failed} ({})", output.status))
        }
    }
}

/// The `callgate` entry `init` wrote into the Claude Code config.
fn client_entry(home: &Path) -> Result<(String, Vec<String>), String> {
    let path = home.join(".claude.json");
    let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let config: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))?;
    let entry = &config["mcpServers"]["callgate"];
    let command = entry["command"]
        .as_str()
        .ok_or("~/.claude.json has no callgate entry: init did not point the client at callgate")?;
    let args = entry["args"]
        .as_array()
        .map(|args| {
            args.iter()
                .filter_map(|a| a.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    Ok((command.to_string(), args))
}

/// The client's first call: `github.get_issue` through `call_tool`, from
/// the server `init` pointed the client at. Its answer must be `ok`.
fn client_call(home: &Path) -> Result<(), String> {
    let (command, args) = client_entry(home)?;
    let child = Command::new(&command)
        .args(&args)
        .current_dir(home)
        .env_clear()
        .env("HOME", home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("LANG", "C.UTF-8")
        // Its workers' scratch stays in the temporary home, as the blocks'.
        .env("TMPDIR", home.join("tmp"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("{command}: {e}"))?;
    // Ended on every way out of here, after `input` closes (it is dropped
    // first, being declared later).
    let mut serve = Serve(child);
    let mut input = serve.0.stdin.take().ok_or("no stdin")?;
    let output = serve.0.stdout.take().ok_or("no stdout")?;
    let (lines, read) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(output).lines() {
            if lines.send(line).is_err() {
                break;
            }
        }
    });
    let answer = |id: u64| -> Result<serde_json::Value, String> {
        let deadline = Instant::now() + Duration::from_secs(ANSWER_S);
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let line = read
                .recv_timeout(left)
                .map_err(|_| format!("callgate gave no answer to request {id} in {ANSWER_S} s"))?
                .map_err(|e| format!("reading callgate: {e}"))?;
            let message: serde_json::Value =
                serde_json::from_str(&line).map_err(|e| format!("callgate wrote {line:?}: {e}"))?;
            if message["id"] == id {
                return Ok(message);
            }
        }
    };
    let mut send = |message: serde_json::Value| -> Result<(), String> {
        writeln!(input, "{message}").map_err(|e| format!("writing to callgate: {e}"))
    };
    send(serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": {"protocolVersion": REVISION, "capabilities": {},
                   "clientInfo": {"name": "quickstart", "version": "0"}}
    }))?;
    let initialized = answer(1)?;
    if let Some(error) = initialized.get("error") {
        return Err(format!("callgate refused the client's initialize: {error}"));
    }
    let revision = &initialized["result"]["protocolVersion"];
    if revision != REVISION {
        return Err(format!(
            "callgate answered initialize with protocol version {revision}, not the {REVISION} \
             the client offered"
        ));
    }
    send(serde_json::json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))?;
    send(serde_json::json!({
        "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": {"name": "call_tool",
                   "arguments": {"tool": "github.get_issue", "arguments": {}}}
    }))?;
    let called = answer(2)?;
    let result = &called["result"];
    let text: Vec<&str> = result["content"]
        .as_array()
        .map(|blocks| blocks.iter().filter_map(|b| b["text"].as_str()).collect())
        .unwrap_or_default();
    if result["isError"] == true || text.iter().map(|t| t.trim()).collect::<Vec<_>>() != ["ok"] {
        return Err(format!(
            "the first call's answer is not the mock's ok: {called}"
        ));
    }
    Ok(())
}

/// The revision the client offers: one interface.md lists for clients.
const REVISION: &str = "2025-11-25";

/// How long `serve` has to exit once its input closes, before it is killed.
const END_S: u64 = 10;

/// The `serve` the client started: on drop, it is given [`END_S`] to exit
/// after its input closed, then killed, and reaped either way.
struct Serve(std::process::Child);

impl Drop for Serve {
    fn drop(&mut self) {
        drop(self.0.stdin.take());
        let deadline = Instant::now() + Duration::from_secs(END_S);
        while Instant::now() < deadline {
            if matches!(self.0.try_wait(), Ok(Some(_))) {
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The throwaway Claude Code config: one server, `github`, the test kit's
/// mock, with no token.
fn client_config(home: &Path, mock: &Path) -> Result<(), String> {
    let scenario = home.join("github-scenario.json");
    let tool = |name: &str| {
        serde_json::json!({"name": name, "description": format!("The {name} tool."),
                           "inputSchema": {"type": "object"}})
    };
    let scenario_json = serde_json::json!({
        "name": "github",
        "tools": [tool("list_issues"), tool("get_issue")],
        "responses": {"list_issues": {"text": "ok"}, "get_issue": {"text": "ok"}}
    });
    fs::write(&scenario, scenario_json.to_string()).map_err(|e| e.to_string())?;
    let config = serde_json::json!({
        "mcpServers": {"github": {
            "type": "stdio",
            "command": mock,
            "args": ["--scenario", scenario, "--record", home.join("github-calls.jsonl")]
        }}
    });
    fs::write(home.join(".claude.json"), config.to_string()).map_err(|e| e.to_string())
}

/// What pipx's first run installs into its shared libraries, downloaded
/// into `wheels` before the timed part, so the quickstart's own install
/// reaches no index.
fn pipx_needs(wheels: &Path) -> Result<(), String> {
    let output = Command::new("python3")
        .args([
            "-m",
            "pip",
            "download",
            "--disable-pip-version-check",
            "--no-deps",
            "--dest",
        ])
        .arg(wheels)
        .args(["pip", "setuptools", "wheel"])
        .output()
        .map_err(|e| format!("python3 -m pip download: {e}"))?;
    if output.status.success() {
        println!(
            "quickstart: pip, setuptools and wheel are in {} (not timed)",
            wheels.display()
        );
        Ok(())
    } else {
        Err(format!(
            "python3 -m pip download pip setuptools wheel failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    }
}

/// On macOS the keychain follows `HOME`: the temporary home gets one of its
/// own before the blocks run, with an empty password, unlocked, as that
/// home's default, and gone with the home. The calls that set it up run
/// with `HOME` the temporary home. The account's own default keychain and
/// search list are read before and after, with the environment the xtask
/// was started with: if they changed, they are put back and the run stops,
/// so nothing of the account's keychain settings is left changed. Not
/// timed. `program` is `security` (a stand-in in the rows).
fn temporary_keychain(home: &Path, program: &Path) -> Result<(), String> {
    let keychain = home.join("Library/Keychains/quickstart.keychain-db");
    // The user's keychain preferences (the default, the search list) are
    // kept in `Library/Preferences` under the home, which a new home has
    // not (the architect's 8208068696 on #733).
    for dir in [
        keychain.parent().expect("a directory").to_path_buf(),
        home.join("Library/Preferences"),
    ] {
        fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let path = keychain.display().to_string();
    // The account's own keychain settings, read as the xtask was started
    // (the person's own home on a Mac of theirs), before and after: the
    // calls below are made with the temporary home, and that they leave
    // the account's settings alone is checked, not assumed (the
    // architect's 8208281087 on #733).
    let before = account_keychains(program)?;
    let changed = set_up(home, &keychain, &path, program);
    let after = account_keychains(program);
    if after.as_ref() != Ok(&before) {
        let what = match &after {
            Ok(after) => format!("they were {after}"),
            Err(error) => format!("they could not be read again ({error})"),
        };
        let restore = restore_keychains(program, &before);
        return Err(match account_keychains(program) {
            Ok(again) if again == before => format!(
                "the rig changed the account's own keychain settings, and has put them back: \
                 before the rig they were {before}; {what}"
            ),
            again => format!(
                "the rig changed the account's own keychain settings, and they are not back \
                 ({restore}; read again: {}): before the rig they were {before}, so put them \
                 back by hand; {what}",
                match again {
                    Ok(again) => again.to_string(),
                    Err(error) => format!("unreadable, {error}"),
                }
            ),
        });
    }
    let (default, list) = changed?;
    println!(
        "quickstart: the temporary home has a keychain of its own, {} (not timed): \
         its default is {default}, its search list {list}; the account's own settings before \
         the rig: {before}, after: {}",
        keychain.display(),
        after.map(|after| after.to_string()).unwrap_or_default()
    );
    Ok(())
}

/// One reading of the account's own keychain settings.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Account {
    /// The default keychain, or `None`: the account has no default.
    default: Option<String>,
    /// The search list, in order.
    list: Vec<String>,
}

impl std::fmt::Display for Account {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let default = self.default.as_deref().unwrap_or("none");
        let list = if self.list.is_empty() {
            "empty".to_owned()
        } else {
            self.list.join(", ")
        };
        write!(f, "default {default}, search list {list}")
    }
}

/// The account's own `security default-keychain -d user` and
/// `security list-keychains -d user`, with the environment the xtask was
/// started with. A read that failed is not a reading: it is an error (the
/// architect's 8208426042 on #733, point 1). "No default keychain" is a
/// state of its own, told by the exit status and the text together.
fn account_keychains(program: &Path) -> Result<Account, String> {
    // Each reading is taken only in a known form (the architect's
    // 8209997708 on #733): stdout and stderr apart, every line read.
    let read = |args: &[&str]| -> Result<(bool, String, String), String> {
        let output = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("security {}: {e}", args[0]))?;
        Ok((
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ))
    };
    let unread = |command: &str, out: &str, err: &str| {
        format!(
            "`security {command}` gave no reading in a form the rig knows, so the account's \
             keychain settings are left as they are: stdout {:?}, stderr {:?}",
            out.trim(),
            err.trim()
        )
    };
    // The default: exit 0 with exactly one quoted path, or the
    // could-not-be-found failure, which is no default.
    let (ok, out, err) = read(&["default-keychain", "-d", "user"])?;
    let lines: Vec<&str> = out.lines().filter(|l| !l.trim().is_empty()).collect();
    let default = match (ok, lines.as_slice()) {
        (true, [line]) => {
            Some(quoted_path(line).ok_or_else(|| unread("default-keychain -d user", &out, &err))?)
        }
        (false, _) if format!("{out}{err}").contains("could not be found") => None,
        _ => return Err(unread("default-keychain -d user", &out, &err)),
    };
    // The search list: exit 0, and every non-empty line one quoted path.
    let (ok, out, err) = read(&["list-keychains", "-d", "user"])?;
    if !ok {
        return Err(unread("list-keychains -d user", &out, &err));
    }
    let list = out
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(quoted_path)
        .collect::<Option<Vec<String>>>()
        .ok_or_else(|| unread("list-keychains -d user", &out, &err))?;
    Ok(Account { default, list })
}

/// `line`, trimmed, when it is one path in double quotes and nothing else.
fn quoted_path(line: &str) -> Option<String> {
    let inner = line.trim().strip_prefix('"')?.strip_suffix('"')?;
    (!inner.is_empty() && !inner.contains('"')).then(|| inner.to_owned())
}

/// Puts back the account's settings as `before` read them, and says what
/// it did. An empty search list is never written (point 2), and a default
/// of none cannot be set back: each is said instead.
fn restore_keychains(program: &Path, before: &Account) -> String {
    let set = |args: &[&str]| {
        Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false)
    };
    let mut done = Vec::new();
    if before.list.is_empty() {
        done.push("the search list was empty, and an empty one is not written".to_owned());
    } else {
        let mut args = vec!["list-keychains", "-d", "user", "-s"];
        args.extend(before.list.iter().map(String::as_str));
        done.push(if set(&args) {
            "the search list was set".to_owned()
        } else {
            "setting the search list failed".to_owned()
        });
    }
    match &before.default {
        Some(default) => done.push(if set(&["default-keychain", "-d", "user", "-s", default]) {
            "the default was set".to_owned()
        } else {
            "setting the default failed".to_owned()
        }),
        None => done.push("the default was none before, and none cannot be set back".to_owned()),
    }
    done.join("; ")
}

/// The five calls that give the temporary home its keychain, and what the
/// home's own `security` then reads back: its default and its search list.
fn set_up(
    home: &Path,
    keychain: &Path,
    path: &str,
    program: &Path,
) -> Result<(String, String), String> {
    for args in [
        vec!["create-keychain", "-p", "", path],
        vec!["unlock-keychain", "-p", "", path],
        vec!["set-keychain-settings", path],
        vec!["list-keychains", "-d", "user", "-s", path],
        vec!["default-keychain", "-d", "user", "-s", path],
    ] {
        let output = security(program, home, &args)?;
        if !output.status.success() {
            return Err(format!(
                "security {} failed: {}",
                args[0],
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
    }
    // A rig that could not set up has not run the page: read back what
    // the home's own `security` now sees, and stop before any block when
    // its default is not the new keychain.
    let shown = |args: &[&str]| -> Result<String, String> {
        let output = security(program, home, args)?;
        Ok(format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout).trim(),
            String::from_utf8_lossy(&output.stderr).trim()
        ))
    };
    let default = shown(&["default-keychain", "-d", "user"])?;
    let list = shown(&["list-keychains", "-d", "user"])?;
    let real = fs::canonicalize(keychain)
        .map(|real| real.display().to_string())
        .unwrap_or_else(|_| path.to_owned());
    if !default.contains(path) && !default.contains(&real) {
        return Err(format!(
            "the temporary home's default keychain is not the one made for it ({path}): \
             `security default-keychain -d user` says {default:?}, and \
             `security list-keychains -d user` says {list:?}"
        ));
    }
    Ok((default, list))
}

/// `security <args>` with `HOME` the temporary home, so nothing of the
/// account's own keychain is read or changed.
fn security(program: &Path, home: &Path, args: &[&str]) -> Result<std::process::Output, String> {
    Command::new(program)
        .args(args)
        .env_clear()
        .env("HOME", home)
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("security {}: {e}", args[0]))
}

fn seconds(duration: Duration) -> String {
    format!("{:.1} s", duration.as_secs_f64())
}

pub fn run(args: &[&str]) -> ExitCode {
    let mut page = None;
    let mut mock = None;
    let mut wheels = None;
    let mut secrets = "file".to_string();
    let mut limit = LIMIT_S;
    let mut from_index = false;
    let mut args = args.iter();
    while let Some(flag) = args.next() {
        if *flag == "--from-index" {
            from_index = true;
            continue;
        }
        let Some(value) = args.next() else {
            return usage();
        };
        // The blocks run in the temporary HOME: a path given relative to
        // here is made absolute before anything changes directory.
        let path = || std::path::absolute(value).map_err(|e| format!("{value}: {e}"));
        match *flag {
            "--page" | "--mock" | "--wheels" => {
                let path = match path() {
                    Ok(path) => path,
                    Err(problem) => {
                        eprintln!("quickstart: {problem}");
                        return ExitCode::from(2);
                    }
                };
                match *flag {
                    "--page" => page = Some(path),
                    "--mock" => mock = Some(path),
                    _ => wheels = Some(path),
                }
            }
            "--secrets" if ["file", "keychain"].contains(value) => secrets = value.to_string(),
            "--limit-s" => match value.parse() {
                Ok(seconds) => limit = seconds,
                Err(_) => return usage(),
            },
            _ => return usage(),
        }
    }
    let (Some(page), Some(mock)) = (page, mock) else {
        return usage();
    };
    // Without the wheels a release build made, block 1 installs whatever
    // the package index holds under that name: only when asked for.
    if wheels.is_none() && !from_index {
        eprintln!(
            "quickstart: give --wheels <dir>, the wheels prerelease-build made, or --from-index \
             to let block 1 install from the package index"
        );
        return usage();
    }
    match quickstart(
        &page,
        &mock,
        wheels.as_deref(),
        &secrets,
        Duration::from_secs(limit),
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(problem) => {
            eprintln!("quickstart: {problem}");
            ExitCode::from(1)
        }
    }
}

fn usage() -> ExitCode {
    eprintln!(
        "usage: cargo xtask quickstart --page <quickstart.html> --mock <mock-mcp-server> \
         (--wheels <dir> | --from-index) [--secrets file|keychain] [--limit-s <seconds>]\n\
         --wheels <dir>    the install block takes its packages from <dir> only\n\
         --from-index      the install block installs from the package index\n\
         --secrets keychain  on macOS, a keychain is made in the temporary home first"
    );
    ExitCode::from(2)
}

fn quickstart(
    page: &Path,
    mock: &Path,
    wheels: Option<&Path>,
    secrets: &str,
    limit: Duration,
) -> Result<(), String> {
    let html = fs::read_to_string(page).map_err(|e| format!("{}: {e}", page.display()))?;
    let (plan, doctor) = read(&blocks(&html), secrets)?;
    let mut before = plan.before.clone();
    if let Some(doctor) = &doctor {
        before[doctor.at] = bracketed(&before[doctor.at]);
    }
    let home = std::env::temp_dir().join(format!(
        "callgate-quickstart-{}-{}",
        std::process::id(),
        Instant::now().elapsed().as_nanos()
    ));
    fs::create_dir_all(home.join("tmp")).map_err(|e| format!("{}: {e}", home.display()))?;
    let outcome = (|| {
        client_config(&home, mock)?;
        if let Some(wheels) = wheels {
            pipx_needs(wheels)?;
        }
        if secrets == "keychain" && cfg!(target_os = "macos") {
            temporary_keychain(&home, Path::new("security"))?;
        }
        let run = Run {
            home: &home,
            wheels,
        };
        let began = Instant::now();
        run.bash(std::slice::from_ref(&plan.install), 1)?;
        let install = began.elapsed();
        println!("quickstart: the install block took {}", seconds(install));
        let printed = run.bash(&before, 2)?;
        if let Some(doctor) = &doctor {
            let system = system()?;
            doctor_says(doctor, system, &printed)?;
            println!("quickstart: doctor printed what the page says on {system}");
        }
        client_call(&home)?;
        let answered = began.elapsed();
        println!(
            "quickstart: from the first command to the client's answer: {} (limit {})",
            seconds(answered),
            seconds(limit)
        );
        let shown = run.bash(&plan.after, 2 + plan.before.len())?;
        if !shown
            .lines()
            .any(|line| line.contains("direct") && line.contains(" ok "))
        {
            return Err("the last block's output does not show the client's run".into());
        }
        if answered > limit {
            return Err(format!(
                "the quickstart took {}, over its limit of {}",
                seconds(answered),
                seconds(limit)
            ));
        }
        Ok(())
    })();
    let _ = fs::remove_dir_all(&home);
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(mark: Option<&str>, code: &str) -> Block {
        Block {
            mark: mark.map(str::to_string),
            code: code.to_string(),
        }
    }

    #[test]
    fn dx_003_the_pages_blocks_are_read_in_order_with_their_marks() {
        let html = "<p>x</p><pre><code class=\"language-sh\">pipx install callgate-mcp\n</code></pre>\
                    <!-- quickstart: secrets=file -->\
                    <pre><code class=\"language-sh\">echo a &amp;&amp; echo b\n</code></pre>\
                    <pre><code class=\"language-toml\">[x]</code></pre>\
                    <!-- quickstart: client -->\
                    <pre><code class=\"language-sh\">callgate runs list\n</code></pre>";
        assert_eq!(
            blocks(html),
            [
                block(None, "pipx install callgate-mcp\n"),
                block(Some("secrets=file"), "echo a && echo b\n"),
                block(Some("client"), "callgate runs list\n"),
            ]
        );
    }

    /// #733 (8213041330): the block the `doctor` mark names is kept, in
    /// its place.
    #[test]
    fn dx_003_the_plan_keeps_the_block_the_doctor_mark_names() {
        let page = [
            block(None, "install"),
            block(Some("doctor macos=warn:sandbox"), "check"),
            block(Some("client"), "runs"),
        ];
        let plan = plan(&page, "file").expect("a plan");
        assert_eq!(plan.before, ["check"]);
    }

    /// #733 (8214176345, point 1): a check the mark names is one of
    /// doctor's six, on every system, before any block runs.
    #[test]
    fn dx_003_the_plan_refuses_a_doctor_mark_naming_a_check_doctor_does_not_have() {
        for mark in ["doctor macos=warn:sandbx", "doctor linux=warn:sandbx"] {
            let page = [
                block(None, "install"),
                block(Some(mark), "check"),
                block(Some("client"), "runs"),
            ];
            let error = plan(&page, "file").expect_err(mark);
            assert!(
                error.contains("not one of doctor's six checks"),
                "{mark}: {error}"
            );
        }
    }

    /// #733 (8214176345, point 2): an unmarked block with the word doctor
    /// anywhere in its text is refused, however `callgate` is started.
    #[test]
    fn dx_003_the_plan_refuses_an_unmarked_block_that_names_doctor_anywhere() {
        for code in [
            "x && callgate doctor\n",
            "npx callgate doctor\n",
            "uvx --from callgate-mcp callgate doctor\n",
        ] {
            let page = [
                block(None, "install"),
                block(None, code),
                block(Some("client"), "runs"),
            ];
            let error = plan(&page, "file").expect_err(code);
            assert!(error.contains("without the doctor mark"), "{code}: {error}");
        }
    }

    /// #733 (8213893075, point 3).
    #[test]
    fn dx_003_the_plan_refuses_a_page_that_runs_doctor_without_the_mark() {
        for code in [
            "callgate doctor\n",
            "callgate check x\n  callgate doctor --json\n",
        ] {
            let page = [
                block(None, "install"),
                block(None, code),
                block(Some("client"), "runs"),
            ];
            let error = plan(&page, "file").expect_err(code);
            assert!(error.contains("without the doctor mark"), "{code}: {error}");
        }
    }

    #[test]
    fn dx_003_the_plan_refuses_a_doctor_mark_it_cannot_read() {
        for mark in [
            "doctor windows=warn:sandbox",
            "doctor macos=fail:sandbox",
            "doctor macos=warn:",
            "doctor macos=warn:Sandbox",
            "doctor macos=sandbox",
            "doctor macos=warn:sandbox macos=warn:policy",
            "doctor macos=warn:sandbox,warn:sandbox",
        ] {
            let page = [
                block(None, "install"),
                block(Some(mark), "check"),
                block(Some("client"), "runs"),
            ];
            let error = plan(&page, "file").expect_err(mark);
            assert!(error.contains("the doctor mark"), "{mark}: {error}");
        }
        let twice = [
            block(None, "install"),
            block(Some("doctor"), "check"),
            block(Some("doctor"), "check again"),
            block(Some("client"), "runs"),
        ];
        let error = plan(&twice, "file").expect_err("twice");
        assert!(error.contains("the doctor mark twice"), "{error}");
        let late = [
            block(None, "install"),
            block(Some("client"), "runs"),
            block(Some("doctor"), "check"),
        ];
        let error = plan(&late, "file").expect_err("after the call");
        assert!(error.contains("the doctor mark after"), "{error}");
    }

    #[test]
    fn dx_003_the_plan_keeps_one_secret_store_and_splits_at_the_client() {
        let page = [
            block(None, "install"),
            block(None, "dir"),
            block(Some("secrets=keychain"), "keychain"),
            block(Some("secrets=file"), "file"),
            block(None, "rule"),
            block(Some("client"), "runs"),
        ];
        assert_eq!(
            plan(&page, "file").expect("a plan"),
            Plan {
                install: "install".into(),
                before: vec!["dir".into(), "file".into(), "rule".into()],
                after: vec!["runs".into()],
            }
        );
        assert_eq!(
            plan(&page, "keychain").expect("a plan").before,
            ["dir", "keychain", "rule"]
        );
        assert!(plan(&page[..5], "file").is_err(), "no client mark");
        let unknown = [
            block(None, "a"),
            block(Some("other"), "b"),
            block(Some("client"), "c"),
        ];
        assert!(plan(&unknown, "file").is_err(), "an unknown mark");
    }

    /// A stand-in for `security` (the architect's 8208426042 on #733, point
    /// 4): it keeps the account's default keychain and search list, and the
    /// temporary home's, in files in `dir`, answers as `security` does, and
    /// records each call with its `HOME` in `dir/calls`. A call with `HOME`
    /// the temporary home is the home's; any other, the account's. Files in
    /// `dir` change it: `fail-list-read` (reading the account's search list
    /// fails), `leak` (setting the home's default or search list sets the
    /// account's too), `fail-restore` (setting the account's fails), and,
    /// for a reading in no known form (8209997708 on #733), `odd-default`
    /// (the default is read as a line that is no quoted path),
    /// `two-defaults` (two quoted paths) and `odd-list` (a line of the
    /// search list that is no quoted path).
    #[cfg(unix)]
    fn stand_in(dir: &Path, home: &Path) -> std::path::PathBuf {
        use std::os::unix::fs::PermissionsExt as _;
        let script = r#"#!/bin/sh
d='DIR'
printf '%s\n' "$*" >> "$d/calls"
if [ "$HOME" = 'HOME_' ]; then who=home; else who=account; fi
case "$1" in
  create-keychain|unlock-keychain|set-keychain-settings) exit 0 ;;
  default-keychain)
    if [ "$4" = "-s" ]; then
      if [ "$who" = account ] && [ -f "$d/fail-restore" ]; then echo "security: refused" >&2; exit 1; fi
      printf '%s' "$5" > "$d/$who-default"
      if [ "$who" = home ] && [ -f "$d/leak" ]; then printf '%s' "$5" > "$d/account-default"; fi
      exit 0
    fi
    if [ -f "$d/odd-default" ]; then echo "keychain: login"; exit 0; fi
    if [ -f "$d/two-defaults" ]; then printf '    "%s"\n    "%s"\n' /a /b; exit 0; fi
    if [ -s "$d/$who-default" ]; then printf '    "%s"\n' "$(cat "$d/$who-default")"; exit 0; fi
    echo "security: SecKeychainCopyDefault: A default keychain could not be found." >&2
    exit 50 ;;
  list-keychains)
    if [ "$4" = "-s" ]; then
      if [ "$who" = account ] && [ -f "$d/fail-restore" ]; then echo "security: refused" >&2; exit 1; fi
      shift 4
      : > "$d/$who-list"
      for k in "$@"; do printf '%s\n' "$k" >> "$d/$who-list"; done
      if [ "$who" = home ] && [ -f "$d/leak" ]; then cp "$d/home-list" "$d/account-list"; fi
      exit 0
    fi
    if [ "$who" = account ] && [ -f "$d/fail-list-read" ]; then echo "security: cannot read the list" >&2; exit 1; fi
    if [ -f "$d/$who-list" ]; then while IFS= read -r k; do printf '    "%s"\n' "$k"; done < "$d/$who-list"; fi
    if [ -f "$d/odd-list" ]; then echo "    not a quoted path"; fi
    exit 0 ;;
esac
exit 0
"#
        .replace("DIR", &dir.display().to_string())
        .replace("HOME_", &home.display().to_string());
        let path = dir.join("security");
        fs::write(&path, script).expect("the stand-in");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("its mode");
        path
    }

    /// A temporary home and a stand-in whose account has `default` (none
    /// when empty) and the search list `list`, with the files `modes`.
    #[cfg(unix)]
    fn rig(
        default: &str,
        list: &[&str],
        modes: &[&str],
    ) -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
        let dir = tempfile::tempdir().expect("a directory");
        let home = dir.path().join("home");
        fs::create_dir_all(&home).expect("the home");
        let program = stand_in(dir.path(), &home);
        fs::write(dir.path().join("account-default"), default).expect("the default");
        let listed: String = list.iter().map(|k| format!("{k}\n")).collect();
        fs::write(dir.path().join("account-list"), listed).expect("the list");
        for mode in modes {
            fs::write(dir.path().join(mode), "").expect("a mode");
        }
        (dir, home, program)
    }

    #[cfg(unix)]
    fn calls(dir: &Path) -> Vec<String> {
        fs::read_to_string(dir.join("calls"))
            .unwrap_or_default()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    const LOGIN: &str = "/Users/u/Library/Keychains/login.keychain-db";

    #[cfg(unix)]
    #[test]
    fn dx_003_the_keychain_rig_stops_when_the_accounts_search_list_cannot_be_read() {
        // Point 1: a read that failed is not a reading. Nothing is set.
        let (dir, home, program) = rig(LOGIN, &[LOGIN], &["fail-list-read"]);
        let error = temporary_keychain(&home, &program).expect_err("the rig stops");
        let made = calls(dir.path());
        assert!(
            !made.iter().any(|c| c.contains(" -s")),
            "a setting was changed: {made:?}"
        );
        assert!(error.contains("list-keychains"), "{error}");
    }

    #[cfg(unix)]
    #[test]
    fn dx_003_the_keychain_rig_puts_back_settings_that_changed() {
        // Point 3: settings the rig changed are put back, read again, and
        // only then said to be back.
        let (dir, home, program) = rig(LOGIN, &[LOGIN], &["leak"]);
        let error = temporary_keychain(&home, &program).expect_err("the rig stops");
        assert!(error.contains("has put them back"), "{error}");
        assert_eq!(
            fs::read_to_string(dir.path().join("account-default")).expect("default"),
            LOGIN
        );
        assert_eq!(
            fs::read_to_string(dir.path().join("account-list")).expect("list"),
            format!("{LOGIN}\n")
        );
    }

    #[cfg(unix)]
    #[test]
    fn dx_003_the_keychain_rig_says_not_back_when_the_restore_fails() {
        // Point 3: a restore that did not take is said to be not back, with
        // the first reading whole, for the person to put back by hand.
        let (_dir, home, program) = rig(LOGIN, &[LOGIN], &["leak", "fail-restore"]);
        let error = temporary_keychain(&home, &program).expect_err("the rig stops");
        assert!(error.contains("not back"), "{error}");
        assert!(!error.contains("has put them back"), "{error}");
        assert!(error.contains(LOGIN), "the first reading: {error}");
    }

    #[cfg(unix)]
    #[test]
    fn dx_003_the_keychain_rig_never_writes_an_empty_search_list() {
        // Points 1 and 2: an account with no default and an empty search
        // list. `list-keychains -d user -s` is never called with no path,
        // and the message says the default was changed from none.
        let (dir, home, program) = rig("", &[], &["leak"]);
        let error = temporary_keychain(&home, &program).expect_err("the rig stops");
        let made = calls(dir.path());
        assert!(
            !made
                .iter()
                .any(|c| c.trim_end() == "list-keychains -d user -s"),
            "an empty search list was written: {made:?}"
        );
        assert!(error.contains("none"), "the first default, none: {error}");
    }

    /// The 8209997708 point on #733: a reading is taken only in a known
    /// form. The default: exit 0 with exactly one quoted path, or the
    /// could-not-be-found failure. The search list: exit 0, and every
    /// non-empty line one quoted path. Anything else stops the rig before
    /// any setting changes.
    #[cfg(unix)]
    fn stops_before_any_change(mode: &str, command: &str) {
        let (dir, home, program) = rig(LOGIN, &[LOGIN], &[mode]);
        let error = temporary_keychain(&home, &program).expect_err("the rig stops");
        let made = calls(dir.path());
        assert!(
            !made.iter().any(|c| c.contains(" -s")),
            "{mode}: a setting was changed: {made:?}"
        );
        assert!(error.contains(command), "{mode}: {error}");
    }

    #[cfg(unix)]
    #[test]
    fn dx_003_the_keychain_rig_stops_on_a_default_in_no_known_form() {
        stops_before_any_change("odd-default", "default-keychain");
    }

    #[cfg(unix)]
    #[test]
    fn dx_003_the_keychain_rig_stops_on_two_defaults() {
        stops_before_any_change("two-defaults", "default-keychain");
    }

    #[cfg(unix)]
    #[test]
    fn dx_003_the_keychain_rig_stops_on_a_search_list_line_in_no_known_form() {
        stops_before_any_change("odd-list", "list-keychains");
    }
}
