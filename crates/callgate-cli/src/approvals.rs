//! `callgate approvals list | approve <id> | deny <id> | watch` (APP-005,
//! criterion 2; rulings on #217): answer approval requests from a terminal
//! of your own while a client owns `serve`'s. It reaches `serve` through
//! the store, as `callgate::terminal::Terminal` says.
//!
//! - `list` shows the pending requests; `--json` prints a JSON array of
//!   `{"id", "kind", "run_id", "expires_at", "items": [{"item", "tool"}]}`.
//! - `approve <id>` and `deny <id>` print the id. A run id is refused with
//!   a hint naming the run's pending approval.
//! - `watch` shows each new request as APP-003 renders it, escaped, and
//!   asks approve, deny, grant or skip. `watch --json` writes each new
//!   request as one line, the callback's request body, and reads answers in
//!   interface.md's form from stdin, one per line, parsed exactly as the
//!   callback's are; a refused line is written to stderr as `{"code",
//!   "message"}`, and `watch` reads on.

use std::collections::HashSet;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use callgate::AnswerForm;
use callgate::config;
use callgate::terminal::{Refusal, Shown, Terminal};
use clap::{Arg, ArgMatches, Command, value_parser};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::sync::mpsc;

use crate::{Output, codes as code, escape};

/// How often `watch` looks for new requests.
const WATCH_EVERY: Duration = Duration::from_millis(250);

/// The longest answer line `watch --json` reads; a longer one is refused,
/// as the callback refuses a body over 64 KiB.
const MAX_LINE_BYTES: usize = callgate::MAX_ANSWER_BYTES;

const APPROVALS_HELP: &str = "\
The requests are in the config's [journal] store (the config is found as for
every command: --config FILE, $CALLGATE_CONFIG, ./callgate.toml, then the user
config directory). An answer goes into the store, where callgate serve, waiting
for it, takes it; the first answer from any channel decides. Answering needs the
approval key, the secret callgate.approval-key, which serve signs with.

Exit status:
  0  done
  1  no such approval (unknown_approval), it is decided already
     (approval_decided), the answer is refused (invalid_answer), the config is
     not valid, or the store or the key cannot be read
  2  usage error";

/// `callgate approvals`'s command line.
pub(crate) fn command() -> Command {
    let id = || {
        Arg::new("id")
            .value_name("ID")
            .required(true)
            .value_parser(parse_id)
            .help("The approval's id, `apr_…`, as `callgate approvals list` shows it")
    };
    Command::new("approvals")
        .about("Answer approval requests from a terminal of your own")
        .subcommand_required(true)
        .arg(
            Arg::new("config")
                .long("config")
                .value_name("FILE")
                .value_parser(value_parser!(PathBuf))
                .global(true)
                .help("The config file whose [journal] store to use [default: see below]"),
        )
        .after_help(APPROVALS_HELP)
        .subcommand(
            Command::new("list")
                .about("List the pending requests, oldest first")
                .after_help(APPROVALS_HELP),
        )
        .subcommand(
            Command::new("approve")
                .about("Approve a pending request")
                .after_help(APPROVALS_HELP)
                .arg(id()),
        )
        .subcommand(
            Command::new("deny")
                .about("Deny a pending request")
                .after_help(APPROVALS_HELP)
                .arg(id()),
        )
        .subcommand(
            Command::new("watch")
                .about(
                    "Show each new request and answer it; with --json, requests as lines on \
                     stdout and answers as lines on stdin",
                )
                .after_help(APPROVALS_HELP),
        )
}

/// An approval or run id as typed: letters, digits and `_`, at most 64.
fn parse_id(text: &str) -> Result<String, String> {
    if text.is_empty()
        || text.chars().count() > 64
        || !text.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return Err("an approval id has only letters, digits and `_`, such as apr_…".to_owned());
    }
    Ok(text.to_owned())
}

/// `callgate approvals …`.
pub(crate) fn run(args: &ArgMatches, output: Output) -> ExitCode {
    let (name, sub) = args.subcommand().expect("clap requires a subcommand");
    let what = format!("callgate approvals {name}");
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            return fail(
                &what,
                &refusal(code::IO_ERROR, format!("cannot start a runtime: {error}")),
                output,
            );
        }
    };
    let result = runtime.block_on(async {
        let mut loaded = load(args, output)?;
        // `list` only reads the journal: an old default one is read where it
        // is (ruling Q6 on #280, on #309). `approve` and `deny` write it, so
        // `Terminal::open` moves it first.
        if name == "list"
            && let Some(path) = &loaded.journal.path
        {
            loaded.journal.path = Some(
                crate::runs::reading_path(path, output)
                    .map_err(|error| refusal(code::IO_ERROR, error))?,
            );
        }
        let terminal = Terminal::open(&loaded).await?;
        match name {
            "list" => list(&terminal, output).await,
            "approve" | "deny" => {
                let id = sub.get_one::<String>("id").expect("clap requires the id");
                terminal.decide(id, name == "approve").await?;
                if output.json {
                    outln!(
                        "{}",
                        escape::json(&json!({"id": id, "answer": name}).to_string())
                    );
                } else if !output.quiet {
                    outln!("{}", escape::line(id));
                }
                Ok(())
            }
            _ if output.json => watch_json(&terminal).await,
            _ => watch(&terminal).await,
        }
    });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => fail(&what, &failure, output),
    }
}

fn refusal(code: &'static str, message: String) -> Refusal {
    Refusal {
        code,
        message,
        hint: None,
    }
}

/// Prints `failure` on stderr, its code first, and with `--json` as the
/// one document.
fn fail(what: &str, failure: &Refusal, output: Output) -> ExitCode {
    errln!(
        "{what}: {}: {}: {}",
        output.label("error"),
        failure.code,
        escape::line(&failure.message)
    );
    if let Some(hint) = &failure.hint {
        errln!("  {}: {}", output.label("hint"), escape::line(hint));
    }
    if output.json {
        let document = json!({"error": {"code": failure.code, "message": failure.message}});
        outln!("{}", escape::json(&document.to_string()));
    }
    ExitCode::FAILURE
}

/// The discovered config, loaded.
fn load(args: &ArgMatches, output: Output) -> Result<config::Loaded, Refusal> {
    let flag = args.get_one::<PathBuf>("config").map(PathBuf::as_path);
    let path = match config::discover(flag) {
        Ok((path, _)) => path,
        Err(looked) => {
            let looked: Vec<String> = looked.iter().map(|p| p.display().to_string()).collect();
            return Err(refusal(
                code::IO_ERROR,
                format!(
                    "no config found (looked for {}); pass --config <FILE>, or set \
                     CALLGATE_CONFIG",
                    looked.join(" and ")
                ),
            ));
        }
    };
    let name = path.display().to_string();
    let bytes = config::read_config(&path)
        .map_err(|error| refusal(code::IO_ERROR, format!("cannot read {name}: {error}")))?;
    config::load(&path, &bytes).map_err(|diagnostics| {
        err!("{}", crate::render_all(&name, &diagnostics, output));
        refusal(
            code::CONFIG_INVALID,
            format!("{name} is not a valid config; `callgate check {name}` says why"),
        )
    })
}

async fn list(terminal: &Terminal, output: Output) -> Result<(), Refusal> {
    let pending = terminal.pending().await?;
    if output.json {
        let listed: Vec<Value> = pending.iter().map(|listed| listed.json()).collect();
        outln!("{}", escape::json(&Value::Array(listed).to_string()));
        return Ok(());
    }
    if output.quiet {
        return Ok(());
    }
    if pending.is_empty() {
        outln!("no pending approvals");
        return Ok(());
    }
    for listed in &pending {
        outln!(
            "{}  {}  run {}  expires {}  {}",
            escape::line(&listed.id),
            escape::line(&listed.kind),
            escape::line(&listed.run_id),
            escape::line(&listed.expires_at),
            escape::line(&listed.tools.join(", "))
        );
    }
    Ok(())
}

/// The requests `seen` has not shown yet, marked shown.
async fn new_requests(
    terminal: &Terminal,
    seen: &mut HashSet<String>,
) -> Result<Vec<Shown>, Refusal> {
    Ok(terminal
        .shown()
        .await?
        .into_iter()
        .filter(|shown| seen.insert(shown.id.clone()))
        .collect())
}

/// `watch --json`: requests out, answers in, until stopped.
async fn watch_json(terminal: &Terminal) -> Result<(), Refusal> {
    let mut seen = HashSet::new();
    let (sender, mut answers) = mpsc::channel(16);
    tokio::spawn(read_lines(tokio::io::stdin(), sender));
    let mut ticker = tokio::time::interval(WATCH_EVERY);
    loop {
        tokio::select! {
            _ = ticker.tick() => {
                for shown in new_requests(terminal, &mut seen).await? {
                    outln!("{}", escape::json(&shown.body.to_string()));
                }
            }
            Some(line) = answers.recv() => {
                if let Err(refused) = answer_line(terminal, line).await {
                    let document = json!({"code": refused.code, "message": refused.message});
                    errln!("{}", escape::json(&document.to_string()));
                }
            }
        }
    }
}

/// A line of `input`, or `None` for one over [`MAX_LINE_BYTES`], which is
/// read to its end and dropped.
type Line = Option<Vec<u8>>;

/// Sends each line of `input` to `lines`, until it ends. A line is read at
/// most [`MAX_LINE_BYTES`] at a time, so a line without end holds no more.
async fn read_lines(input: impl AsyncRead + Unpin, lines: mpsc::Sender<Line>) {
    let mut input = BufReader::new(input);
    loop {
        let mut line = Vec::new();
        let mut over = false;
        loop {
            let mut chunk = Vec::new();
            let limit = u64::try_from(MAX_LINE_BYTES + 1).unwrap_or(u64::MAX);
            match tokio::io::AsyncReadExt::take(&mut input, limit)
                .read_until(b'\n', &mut chunk)
                .await
            {
                Ok(0) | Err(_) => {
                    if !line.is_empty() || over {
                        let _ = lines.send((!over).then_some(line)).await;
                    }
                    return;
                }
                Ok(_) => {}
            }
            let ended = chunk.ends_with(b"\n");
            if !over {
                line.extend_from_slice(&chunk);
                over = line.len() > MAX_LINE_BYTES + 2;
                if over {
                    line = Vec::new();
                }
            }
            if ended {
                break;
            }
        }
        if lines.send((!over).then_some(line)).await.is_err() {
            return;
        }
    }
}

/// One answer line of `watch --json`.
async fn answer_line(terminal: &Terminal, line: Line) -> Result<(), Refusal> {
    let Some(line) = line else {
        return Err(refusal(
            "invalid_answer",
            format!("the answer is over {} KiB", MAX_LINE_BYTES / 1024),
        ));
    };
    let line = line.strip_suffix(b"\n").unwrap_or(&line);
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    if line.iter().all(u8::is_ascii_whitespace) {
        return Ok(());
    }
    let form = AnswerForm::parse(line).map_err(|refused| Refusal {
        code: refused.code(),
        message: refused.message().to_owned(),
        hint: None,
    })?;
    terminal.answer(&form).await
}

/// `watch`: each new request shown, escaped, and asked about.
async fn watch(terminal: &Terminal) -> Result<(), Refusal> {
    let mut seen = HashSet::new();
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    outln!("watching for approval requests; Ctrl-C stops");
    loop {
        for shown in new_requests(terminal, &mut seen).await? {
            outln!();
            out!("{}", escape::text(&shown.text));
            if !shown.text.ends_with('\n') {
                outln!();
            }
            // `g` grants an item's offer for its run, or, where a run grant
            // would cover no later call (a direct call), for its
            // conversation; with no item offering a grant there is no `g` (F7
            // of the review of #289). A request of several items, a plan's,
            // asks which items, as the message labels them, then the scope
            // (G4 on the terminal, item 1 of the review of `2d47678b`).
            let items = shown.body["items"].as_array().cloned().unwrap_or_default();
            let scopes_of = |item: &Value| -> Vec<&'static str> {
                if item.get("offer").is_none() {
                    return Vec::new();
                }
                ["run", "conversation"]
                    .into_iter()
                    .filter(|scope| {
                        item["scopes"]
                            .as_array()
                            .is_some_and(|scopes| scopes.iter().any(|offered| offered == scope))
                    })
                    .collect()
            };
            let offering: Vec<u32> = items
                .iter()
                .filter(|item| !scopes_of(item).is_empty())
                .filter_map(|item| item["item"].as_u64().and_then(|n| u32::try_from(n).ok()))
                .collect();
            let several = items.len() > 1;
            let grant_scope = match items.first() {
                Some(first) if !several => scopes_of(first).first().copied(),
                _ => None,
            };
            match (grant_scope, several && !offering.is_empty()) {
                (Some(scope), _) => out!(
                    "{}: [a]pprove, [d]eny, [g]rant for this {scope}, [s]kip? ",
                    escape::line(&shown.id)
                ),
                (None, true) => out!(
                    "{}: [a]pprove, [d]eny, [g]rant, [s]kip? ",
                    escape::line(&shown.id)
                ),
                (None, false) => out!("{}: [a]pprove, [d]eny, [s]kip? ", escape::line(&shown.id)),
            }
            let reply = match lines.next_line().await {
                Ok(Some(reply)) => reply,
                // No more input: nothing more can be answered here.
                Ok(None) | Err(_) => return Ok(()),
            };
            let answer = match (reply.trim(), grant_scope) {
                ("a" | "approve", _) => json!({"id": shown.id, "answer": "approve"}),
                ("d" | "deny", _) => json!({"id": shown.id, "answer": "deny"}),
                ("g" | "grant", Some(scope)) => {
                    json!({"id": shown.id, "answer": "grant", "item": 1,
                                       "scope": scope,
                                       "constraints": items[0]["offer"]})
                }
                ("g" | "grant", None) if several && !offering.is_empty() => {
                    out!("items to grant, as the message labels them (such as 2,5): ");
                    let Ok(Some(named)) = lines.next_line().await else {
                        return Ok(());
                    };
                    let Ok(numbers) =
                        callgate::item_numbers(named.trim_end_matches('\r'), &offering)
                    else {
                        errln!(
                            "invalid_answer: not the numbers of items that offer a grant; {} is \
                             still pending",
                            escape::line(&shown.id)
                        );
                        continue;
                    };
                    let chosen: Vec<&Value> = numbers
                        .iter()
                        .filter_map(|n| items.iter().find(|item| item["item"] == json!(n)))
                        .collect();
                    // The scopes every chosen item offers, `run` first.
                    let common: Vec<&'static str> = ["run", "conversation"]
                        .into_iter()
                        .filter(|scope| chosen.iter().all(|item| scopes_of(item).contains(scope)))
                        .collect();
                    if common.is_empty() {
                        errln!(
                            "invalid_answer: those items offer no scope in common; {} is still \
                             pending",
                            escape::line(&shown.id)
                        );
                        continue;
                    }
                    out!("scope [{}]: ", common.join("/"));
                    let Ok(Some(scope)) = lines.next_line().await else {
                        return Ok(());
                    };
                    let scope = match scope.trim() {
                        "" => common[0],
                        named => match common.iter().find(|offered| **offered == named) {
                            Some(scope) => *scope,
                            None => {
                                errln!(
                                    "invalid_answer: `{}` is not a scope those items offer; {} \
                                     is still pending",
                                    escape::line(named),
                                    escape::line(&shown.id)
                                );
                                continue;
                            }
                        },
                    };
                    let grants: Vec<Value> = chosen
                        .iter()
                        .map(|item| {
                            json!({"item": item["item"], "scope": scope,
                                   "constraints": item["offer"]})
                        })
                        .collect();
                    json!({"id": shown.id, "answer": "approve", "grants": grants})
                }
                _ => {
                    outln!("skipped {}", escape::line(&shown.id));
                    continue;
                }
            };
            let answered = match AnswerForm::from_value(&answer) {
                Ok(form) => terminal.answer(&form).await,
                Err(refused) => Err(refusal(refused.code(), refused.message().to_owned())),
            };
            match answered {
                Ok(()) => outln!("answered {}", escape::line(&shown.id)),
                Err(refused) => errln!("{}: {}", refused.code, escape::line(&refused.message)),
            }
        }
        tokio::time::sleep(WATCH_EVERY).await;
    }
}
