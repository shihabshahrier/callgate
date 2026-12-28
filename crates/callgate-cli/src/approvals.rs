//! `callgate approvals list | approve <id> | deny <id> | watch` (APP-005,
//! criterion 2; rulings on #217): answer approval requests from a terminal
//! of your own while a client owns `serve`'s. It reaches `serve` through
//! the store, as `callgate::terminal::Terminal` says.
//!
//! - `list` shows the pending requests; `--json` prints a JSON array of
//!   `{"id", "kind", "run_id", "expires_at", "items": [{"item", "tool"}]}`.
//!   A pending request whose row the store cannot read (#588) is
//!   `{"id", "unreadable"}` there, or `{"id": null, "rowid", "unreadable"}`
//!   when its id is no approval id, and `list` then exits 1 with
//!   `approval_unreadable` on stderr. `watch` names each such row on stderr
//!   once.
//! - `approve <id>` and `deny <id>` print the id. A run id is refused with
//!   a hint naming the run's pending approval.
//! - `watch` shows each new request as APP-003 renders it, escaped, and
//!   asks approve, deny, grant or skip. `watch --json` writes each new
//!   request as one line, the callback's request body, and reads answers in
//!   interface.md's form from stdin, one per line, parsed exactly as the
//!   callback's are; a refused line is written to stderr as `{"code",
//!   "message"}`, and `watch` reads on. When stdin ends, `watch --json`
//!   answers every line it read and exits 0, printing no request after
//!   it has read the end; Ctrl-C and SIGTERM end it with 130 and 143
//!   (#412).

use std::collections::HashSet;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use callgate::AnswerForm;
use callgate::config;
use callgate::terminal::{Refusal, Shown, Terminal, UnreadableRequest};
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
  0    done; for watch, its input ended
  1    no such approval (unknown_approval), it is decided already
       (approval_decided), the answer is refused (invalid_answer), a request
       cannot be read from the store (approval_unreadable; list shows the
       others all the same), the config is not valid, or the store, the key or
       watch's input cannot be read
  2    usage error
  130  watch --json: stopped by Ctrl-C (143: by SIGTERM)";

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
                     stdout and answers as lines on stdin, until stdin ends",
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
    let result: Result<Ended, Refusal> = runtime.block_on(async {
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
                Ok(Ended::Done)
            }
            _ if output.json => watch_json(&terminal, output)
                .await
                .map(|stop| stop.map_or(Ended::Done, Ended::Stopped)),
            _ => watch(&terminal, output).await.map(|()| Ended::Done),
        }
    });
    // A signal can end `watch --json` while its read of stdin waits on a
    // thread of the runtime's: the exit does not wait for that read.
    runtime.shutdown_background();
    match result {
        Ok(Ended::Done) => ExitCode::SUCCESS,
        // The array on stdout is the one document, so this is on stderr only.
        Ok(Ended::Unreadable(count)) => {
            let requests = if count == 1 { "request" } else { "requests" };
            let message = format!("{count} pending {requests} cannot be read from the store");
            say(&what, &refusal(UNREADABLE, message), output);
            ExitCode::FAILURE
        }
        Ok(Ended::Stopped(stop)) => {
            let message = format!("stopped by {}", stop.name());
            fail(&what, &refusal(code::INTERRUPTED, message), output);
            ExitCode::from(stop.status())
        }
        Err(failure) => fail(&what, &failure, output),
    }
}

/// The code of a pending request whose row the store cannot read (#588).
const UNREADABLE: &str = "approval_unreadable";

/// How a command that did not fail ended.
enum Ended {
    Done,
    /// `watch --json`, by a signal.
    Stopped(crate::Stop),
    /// `list`, with this many requests it could not read among those shown.
    Unreadable(usize),
}

/// `request`'s row, as `list` and `watch` name it: by its id when that has
/// an approval id's shape, else by its number in the table.
fn named(request: &UnreadableRequest) -> String {
    match &request.approval_id {
        Some(id) => escape::line(id),
        None => format!("rowid {}", request.rowid),
    }
}

fn refusal(code: &'static str, message: String) -> Refusal {
    Refusal {
        code,
        message,
        hint: None,
    }
}

/// Prints `failure` on stderr, its code first.
fn say(what: &str, failure: &Refusal, output: Output) {
    errln!(
        "{what}: {}: {}: {}",
        output.label("error"),
        failure.code,
        escape::line(&failure.message)
    );
    if let Some(hint) = &failure.hint {
        errln!("  {}: {}", output.label("hint"), escape::line(hint));
    }
}

/// Prints `failure` on stderr ([`say`]), and with `--json` as the one
/// document.
fn fail(what: &str, failure: &Refusal, output: Output) -> ExitCode {
    say(what, failure, output);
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

async fn list(terminal: &Terminal, output: Output) -> Result<Ended, Refusal> {
    let pending = terminal.pending().await?;
    let unreadable = terminal.unreadable().await?;
    let ended = match unreadable.len() {
        0 => Ended::Done,
        count => Ended::Unreadable(count),
    };
    if output.json {
        let damaged = unreadable.iter().map(|request| match &request.approval_id {
            Some(id) => json!({"id": id, "unreadable": request.why.as_str()}),
            None => {
                json!({"id": null, "rowid": request.rowid, "unreadable": request.why.as_str()})
            }
        });
        let listed: Vec<Value> = pending
            .iter()
            .map(|listed| listed.json())
            .chain(damaged)
            .collect();
        outln!("{}", escape::json(&Value::Array(listed).to_string()));
        return Ok(ended);
    }
    if output.quiet {
        return Ok(ended);
    }
    if pending.is_empty() && unreadable.is_empty() {
        outln!("no pending approvals");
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
    for request in &unreadable {
        outln!(
            "{}  cannot be read: {}",
            named(request),
            request.why.as_str()
        );
    }
    Ok(ended)
}

/// What `watch` has shown already: requests by id, and rows it could not
/// read by their number in the table.
#[derive(Default)]
struct Seen {
    requests: HashSet<String>,
    unreadable: HashSet<i64>,
}

/// Says on stderr, once for the life of a `watch`, that a pending request's
/// row cannot be read (#588): an operator who watches would wait for it
/// otherwise. Never on stdout, which holds requests to answer only.
async fn say_unreadable(
    terminal: &Terminal,
    seen: &mut Seen,
    output: Output,
) -> Result<(), Refusal> {
    for request in terminal.unreadable().await? {
        if !seen.unreadable.insert(request.rowid) {
            continue;
        }
        let message = format!(
            "a pending request cannot be read ({}): {}",
            request.why.as_str(),
            named(&request)
        );
        if output.json {
            let document = json!({"code": UNREADABLE, "message": message});
            errln!("{}", escape::json(&document.to_string()));
        } else {
            errln!("{UNREADABLE}: {message}");
        }
    }
    Ok(())
}

/// The requests `seen` has not shown yet, marked shown.
async fn new_requests(terminal: &Terminal, seen: &mut Seen) -> Result<Vec<Shown>, Refusal> {
    let shown = terminal.shown().await?;
    // Test-hooks builds: a test can hold `watch` here, with what this read
    // found in hand (`hold:new_requests`; criterion 3 of #412).
    callgate::terminal::hold_if_asked("new_requests").await;
    Ok(shown
        .into_iter()
        .filter(|shown| seen.requests.insert(shown.id.clone()))
        .collect())
}

/// What `watch --json` returns once the reader of its stdin has ended:
/// `None` when the input ended, else an `io_error` refusal. A `JoinError`
/// is shown only as `join_error_text` (#43): its own text carries a
/// panicked task's payload, which may hold a secret, and the refusal goes
/// to stdout in the `--json` error document.
fn reader_ended(
    ended: Result<std::io::Result<()>, tokio::task::JoinError>,
) -> Result<Option<crate::Stop>, Refusal> {
    match ended {
        Ok(Ok(())) => Ok(None),
        Ok(Err(error)) => Err(refusal(
            code::IO_ERROR,
            format!("cannot read the answers on stdin: {error}"),
        )),
        Err(joined) => Err(refusal(
            code::IO_ERROR,
            format!(
                "the reader of stdin failed: {}",
                callgate_proto::text::join_error_text(joined.is_panic())
            ),
        )),
    }
}

/// `watch --json`: requests out, answers in, until stdin ends (`None`) or
/// Ctrl-C or SIGTERM stops it (#412). Either is taken only between answers,
/// so an answer being applied is finished first, whole.
async fn watch_json(terminal: &Terminal, output: Output) -> Result<Option<crate::Stop>, Refusal> {
    // Biased, the stop branch first: it is polled, so the signal handlers
    // are installed, before any request is printed, and a program that has
    // read one can signal `watch` and get its status.
    let stop = crate::stop_signal();
    tokio::pin!(stop);
    let mut seen = Seen::default();
    let (sender, mut answers) = mpsc::channel(16);
    let reader = tokio::spawn(read_lines(tokio::io::stdin(), sender));
    let mut ticker = tokio::time::interval(WATCH_EVERY);
    loop {
        tokio::select! {
            biased;
            stop = &mut stop => return Ok(Some(stop)),
            line = answers.recv() => {
                let Some(line) = line else {
                    // Every line read is answered, in order, and the input
                    // is done: ended (exit 0) or failed.
                    return reader_ended(reader.await);
                };
                if let Err(refused) = answer_line(terminal, line).await {
                    let document = json!({"code": refused.code, "message": refused.message});
                    errln!("{}", escape::json(&document.to_string()));
                }
            }
            _ = ticker.tick() => {
                say_unreadable(terminal, &mut seen, output).await?;
                let shown = new_requests(terminal, &mut seen).await?;
                // Once the reader is done, nothing can answer a request, so
                // none is printed (criterion 3 of #412): the loop answers
                // the lines left and ends. The check and the printing are
                // one step of this one-thread runtime, so the reader cannot
                // end between them.
                if answers.is_closed() {
                    continue;
                }
                for shown in shown {
                    outln!("{}", escape::json(&shown.body.to_string()));
                }
            }
        }
    }
}

/// A line of `input`, or `None` for one over [`MAX_LINE_BYTES`], which is
/// read to its end and dropped.
type Line = Option<Vec<u8>>;

/// Sends each line of `input` to `lines`, until it ends, and the last one
/// with no newline too. A line is read at most [`MAX_LINE_BYTES`] at a time,
/// so a line without end holds no more. A read that fails ends it with the
/// error, and the line it cut short is dropped, never answered.
async fn read_lines(
    input: impl AsyncRead + Unpin,
    lines: mpsc::Sender<Line>,
) -> std::io::Result<()> {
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
                Ok(0) => {
                    if !line.is_empty() || over {
                        let _ = lines.send((!over).then_some(line)).await;
                    }
                    return Ok(());
                }
                Err(error) => return Err(error),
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
            return Ok(());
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
async fn watch(terminal: &Terminal, output: Output) -> Result<(), Refusal> {
    let mut seen = Seen::default();
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    outln!("watching for approval requests; Ctrl-C stops");
    loop {
        say_unreadable(terminal, &mut seen, output).await?;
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

#[cfg(test)]
mod tests {
    use super::*;

    /// #414: a reader of stdin that panics ends `watch --json` with
    /// `io_error` and `join_error_text`, never with the panic's payload,
    /// which may hold a secret (#43). The CLI gives no way to make the
    /// reader panic, so this gives `reader_ended` a real `JoinError`.
    #[tokio::test]
    async fn app_005_a_reader_that_panics_is_an_io_error_without_its_payload() {
        let payload = "the-panic-payload-7f3a";
        let joined = tokio::spawn(async move {
            let fail = !payload.is_empty();
            if fail {
                panic!("{payload}");
            }
            Ok::<(), std::io::Error>(())
        })
        .await;
        assert!(joined.as_ref().is_err_and(tokio::task::JoinError::is_panic));
        let Err(refused) = reader_ended(joined) else {
            panic!("a reader that panicked is refused");
        };
        assert_eq!(refused.code, code::IO_ERROR);
        assert_eq!(
            refused.message,
            "the reader of stdin failed: the task panicked"
        );
        assert!(!refused.message.contains(payload));
    }

    /// #414: a reader whose read failed is `io_error`, with the I/O error.
    #[test]
    fn app_005_a_reader_whose_read_failed_is_an_io_error() {
        let failed = std::io::Error::other("the read failed");
        let Err(refused) = reader_ended(Ok(Err(failed))) else {
            panic!("a failed read is refused");
        };
        assert_eq!(refused.code, code::IO_ERROR);
        assert_eq!(
            refused.message,
            "cannot read the answers on stdin: the read failed"
        );
    }

    /// #414: a reader that read to the end of its input ends `watch` with
    /// no stop, so exit 0.
    #[test]
    fn app_005_a_reader_at_the_end_of_its_input_ends_watch() {
        assert!(matches!(reader_ended(Ok(Ok(()))), Ok(None)));
    }
}
