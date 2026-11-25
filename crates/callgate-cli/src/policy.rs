//! `callgate policy test <FIXTURES>` and `callgate policy explain <CALL>`
//! (GAT-008; cli.md, "`callgate policy`"): decide calls with the gate
//! itself, from the facts a file gives, under the config's policy or the
//! one a fixture file names. They start no server, resolve no secret, and
//! open or write no journal: `callgate::policy_test` decides with a
//! decision log that keeps nothing.
//!
//! - `test` decides every `[[fixture]]` and compares each decision with its
//!   `[fixture.expect]`: exit 0 when all match, 1 on any mismatch
//!   (`fixtures_failed`), on a fixture file that cannot be parsed
//!   (`fixture_invalid`) or on a config that is not valid
//!   (`config_invalid`).
//! - `explain` prints one call's decision: the verdict, the matching rules,
//!   the deciding rule and its reason, each label with where it came from,
//!   the taint it read and the policy's hash. It exits 0 whatever the
//!   verdict.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use callgate::config;
use callgate::policy_test::{
    self, Approved, Decided, Decider, Fixture, FixtureCall, FixtureError, Fixtures,
};
use clap::{Arg, ArgMatches, Command, value_parser};
use serde_json::{Value, json};

use crate::{Output, codes as code, escape, plural};

const POLICY_HELP: &str = "\
The policy is the config's, found as for every command (--config FILE,
$CALLGATE_CONFIG, ./callgate.toml, then the user config directory). Only its
policy decides: no server starts, no secret is resolved, and no journal is
opened or written. Each call is decided by the gate itself, from the facts the
file gives (docs/reference/cli.md, \"callgate policy\").";

const TEST_HELP: &str = "\
A fixture file may name its own policy instead, with `policy = \"<path>\"`,
relative to the fixture file; --config then is a usage error.

Exit status:
  0  every fixture's decision is the one it expects
  1  a fixture's decision differs (fixtures_failed), the fixture file cannot be
     read or parsed (fixture_invalid, io_error), or the config is not valid
     (config_invalid)
  2  usage error, also --config with a fixture file that names its own policy";

const EXPLAIN_HELP: &str = "\
Exit status:
  0  the call is explained, whatever its verdict
  1  the call file cannot be read or parsed (fixture_invalid, io_error), or the
     config is not valid (config_invalid)
  2  usage error";

/// `callgate policy`'s command line.
pub(crate) fn command() -> Command {
    Command::new("policy")
        .about("Test and explain the gate's decisions, from files of calls")
        .subcommand_required(true)
        .arg(
            Arg::new("config")
                .long("config")
                .value_name("FILE")
                .value_parser(value_parser!(PathBuf))
                .global(true)
                .help("The config whose policy decides [default: see below]"),
        )
        .after_help(POLICY_HELP)
        .subcommand(
            Command::new("test")
                .about(
                    "Decide every fixture's call and check each decision against what it expects",
                )
                .arg(
                    Arg::new("fixtures")
                        .value_name("FIXTURES")
                        .required(true)
                        .value_parser(value_parser!(PathBuf))
                        .help("A TOML file of [[fixture]] entries"),
                )
                .after_help(format!("{POLICY_HELP}\n\n{TEST_HELP}")),
        )
        .subcommand(
            Command::new("explain")
                .about("Show why the gate decides one call as it does")
                .arg(
                    Arg::new("call")
                        .value_name("CALL")
                        .required(true)
                        .value_parser(value_parser!(PathBuf))
                        .help("A JSON file: one fixture's keys, without `expect`"),
                )
                .after_help(format!("{POLICY_HELP}\n\n{EXPLAIN_HELP}")),
        )
}

/// A failure, exit 1: its code and its message.
struct Failure {
    code: &'static str,
    message: String,
}

impl Failure {
    fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    fn invalid(error: &FixtureError) -> Self {
        Self::new(code::FIXTURE_INVALID, error.to_string())
    }
}

/// `callgate policy …`.
pub(crate) fn run(args: &ArgMatches, output: Output) -> ExitCode {
    let (name, sub) = args.subcommand().expect("clap requires a subcommand");
    let flag = sub.get_one::<PathBuf>("config").map(PathBuf::as_path);
    match name {
        "test" => {
            let file = sub
                .get_one::<PathBuf>("fixtures")
                .expect("clap requires FIXTURES");
            test(file, flag, output)
        }
        "explain" => {
            let file = sub.get_one::<PathBuf>("call").expect("clap requires CALL");
            explain(file, flag, output)
        }
        _ => unreachable!("clap knows only test and explain"),
    }
}

/// A runtime for the gate's `check`, which awaits nothing that blocks.
fn runtime() -> Result<tokio::runtime::Runtime, Failure> {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .map_err(|error| Failure::new(code::IO_ERROR, format!("cannot start a runtime: {error}")))
}

/// The config at `path`, or the discovered one, loaded as `serve` loads it
/// (no server started, no secret resolved), with its warnings on stderr.
fn load(
    path: Option<PathBuf>,
    flag: Option<&Path>,
    output: Output,
) -> Result<(String, config::Loaded), Failure> {
    let path = match path {
        Some(path) => path,
        None => match config::discover(flag) {
            Ok((path, _)) => path,
            Err(looked) => {
                let looked: Vec<String> = looked.iter().map(|p| p.display().to_string()).collect();
                return Err(Failure::new(
                    code::IO_ERROR,
                    format!(
                        "no config found (looked for {}); pass --config <FILE>, or name the \
                         policy in the fixture file with `policy = \"<path>\"`",
                        looked.join(" and ")
                    ),
                ));
            }
        },
    };
    let name = path.display().to_string();
    let bytes = config::read_config(&path)
        .map_err(|error| Failure::new(code::IO_ERROR, format!("cannot read {name}: {error}")))?;
    let loaded = config::load(&path, &bytes).map_err(|diagnostics| {
        err!("{}", crate::render_all(&name, &diagnostics, output));
        Failure::new(
            code::CONFIG_INVALID,
            format!("{name} is not a valid config; `callgate check {name}` says why"),
        )
    })?;
    for warning in &loaded.warnings {
        err!("{}", crate::render(&name, warning, "warning", output));
    }
    Ok((name, loaded))
}

/// Prints `failure`, and `document` with its `error`, for `--json`.
fn fail(what: &str, failure: &Failure, mut document: Value, output: Output) -> ExitCode {
    errln!(
        "callgate policy {what}: {}: {}",
        output.label("error"),
        escape::line(&failure.message)
    );
    if output.json {
        document["error"] = json!({"code": failure.code, "message": failure.message});
        outln!("{}", escape::json(&document.to_string()));
    }
    ExitCode::FAILURE
}

// --- test --------------------------------------------------------------------------

/// One fixture's result.
struct Tested<'f> {
    fixture: &'f Fixture,
    decided: Decided,
    passed: bool,
}

fn test(path: &Path, flag: Option<&Path>, output: Output) -> ExitCode {
    let file = path.display().to_string();
    let mut document = json!({"file": file, "policy": null, "policy_hash": null, "fixtures": []});
    let fixtures = match read_fixtures(path, &file) {
        Ok(fixtures) => fixtures,
        Err(failure) => return fail("test", &failure, document, output),
    };
    // Ruling 2 on #212: one policy decides, and it is always clear which.
    let own = match (&fixtures.policy, flag) {
        (Some(_), Some(_)) => {
            errln!(
                "callgate policy test: {}: {} names its own policy (`policy = …`), so \
                 --config cannot choose another",
                output.label("error"),
                escape::line(&file)
            );
            errln!(
                "  {}: drop --config, or the fixture file's `policy`",
                output.label("hint")
            );
            return ExitCode::from(2);
        }
        (Some(policy), None) => Some(path.parent().unwrap_or_else(|| Path::new("")).join(policy)),
        (None, _) => None,
    };
    let (policy, loaded) = match load(own, flag, output) {
        Ok(loaded) => loaded,
        Err(failure) => return fail("test", &failure, document, output),
    };
    document["policy"] = json!(policy);
    let decider = Decider::new(loaded);
    document["policy_hash"] = json!(decider.policy_hash());
    let tested = match runtime().and_then(|runtime| {
        runtime.block_on(async {
            let mut tested = Vec::with_capacity(fixtures.fixtures.len());
            for fixture in &fixtures.fixtures {
                let decided = decider
                    .decide(&fixture.call, &file)
                    .await
                    .map_err(|error| Failure::invalid(&error))?;
                let passed = fixture.expect.matches(&decided);
                tested.push(Tested {
                    fixture,
                    decided,
                    passed,
                });
            }
            Ok(tested)
        })
    }) {
        Ok(tested) => tested,
        Err(failure) => return fail("test", &failure, document, output),
    };
    let failed = tested.iter().filter(|t| !t.passed).count();
    document["fixtures"] = Value::Array(tested.iter().map(fixture_json).collect());
    document["passed"] = json!(tested.len() - failed);
    document["failed"] = json!(failed);
    for result in &tested {
        if result.passed {
            if !output.json && !output.quiet {
                outln!(
                    "ok    {}: {}",
                    escape::line(&result.fixture.name),
                    shown(&result.decided)
                );
            }
        } else {
            print_mismatch(result, &file, output);
        }
    }
    if failed == 0 {
        if output.json {
            outln!("{}", escape::json(&document.to_string()));
        } else if !output.quiet {
            outln!(
                "{}: {} passed",
                escape::line(&file),
                plural(tested.len(), "fixture")
            );
        }
        return ExitCode::SUCCESS;
    }
    let failure = Failure::new(
        code::FIXTURES_FAILED,
        format!("{} of {} failed", failed, plural(tested.len(), "fixture")),
    );
    fail("test", &failure, document, output)
}

/// The fixture file at `path`, parsed.
fn read_fixtures(path: &Path, file: &str) -> Result<Fixtures, Failure> {
    let bytes = policy_test::read_fixtures(path)
        .map_err(|error| Failure::new(code::IO_ERROR, format!("cannot read {file}: {error}")))?;
    Fixtures::parse(file, &bytes).map_err(|error| Failure::invalid(&error))
}

/// A mismatch, on stderr: the fixture, where it is, what it expected and
/// what the gate decided.
fn print_mismatch(result: &Tested<'_>, file: &str, output: Output) {
    let fixture = result.fixture;
    let place = fixture
        .position
        .map(|at| format!("{file}:{}:{}", at.line, at.column))
        .unwrap_or_else(|| file.to_owned());
    errln!(
        "{}  {} ({})",
        output.label_as("error", "FAIL"),
        escape::line(&fixture.name),
        escape::line(&place)
    );
    let expect = &fixture.expect;
    let mut expected = vec![expect.verdict.as_str().to_owned()];
    if let Some(code) = &expect.code {
        expected.push(format!("code {}", escape::line(code)));
    }
    if let Some(rule) = &expect.rule {
        expected.push(format!("rule {}", escape::line(rule)));
    }
    if let Some(rules) = &expect.rules {
        expected.push(format!("rules [{}]", list(rules)));
    }
    let decided = &result.decided;
    let mut actual = vec![decided.verdict.as_str().to_owned()];
    actual.push(format!(
        "code {}",
        decided
            .code
            .as_deref()
            .map_or_else(|| "none".to_owned(), escape::line)
    ));
    actual.push(format!(
        "rule {}",
        decided
            .rule
            .as_deref()
            .map_or_else(|| "none".to_owned(), escape::line)
    ));
    actual.push(format!("rules [{}]", list(&decided.rules)));
    errln!("      expected: {}", expected.join(", "));
    errln!("      decided:  {}", actual.join(", "));
}

fn fixture_json(result: &Tested<'_>) -> Value {
    let decided = &result.decided;
    json!({
        "name": result.fixture.name,
        "line": result.fixture.position.map(|at| at.line),
        "passed": result.passed,
        "verdict": decided.verdict.as_str(),
        "code": decided.code,
        "rule": decided.rule,
        "rules": decided.rules,
        "expected": result.fixture.expect.json(),
    })
}

// --- explain -----------------------------------------------------------------------

fn explain(path: &Path, flag: Option<&Path>, output: Output) -> ExitCode {
    let file = path.display().to_string();
    let mut document = json!({"call": file, "policy": null});
    let call = match policy_test::read_call(path)
        .map_err(|error| Failure::new(code::IO_ERROR, format!("cannot read {file}: {error}")))
        .and_then(|bytes| {
            FixtureCall::parse(&file, &bytes).map_err(|error| Failure::invalid(&error))
        }) {
        Ok(call) => call,
        Err(failure) => return fail("explain", &failure, document, output),
    };
    let (policy, loaded) = match load(None, flag, output) {
        Ok(loaded) => loaded,
        Err(failure) => return fail("explain", &failure, document, output),
    };
    document["policy"] = json!(policy);
    let decider = Decider::new(loaded);
    let decided = match runtime().and_then(|runtime| {
        runtime.block_on(async {
            decider
                .decide(&call, &file)
                .await
                .map_err(|error| Failure::invalid(&error))
        })
    }) {
        Ok(decided) => decided,
        Err(failure) => return fail("explain", &failure, document, output),
    };
    if output.json {
        let mut explained = decided.json();
        explained["call"] = json!(file);
        explained["policy"] = json!(policy);
        outln!("{}", escape::json(&explained.to_string()));
        return ExitCode::SUCCESS;
    }
    if output.quiet {
        return ExitCode::SUCCESS;
    }
    let row = |key: &str, value: &str| outln!("{:<20}{value}", format!("{key}:"));
    let dash = |value: Option<&str>| value.map_or_else(|| "-".to_owned(), escape::line);
    row(
        "call",
        &format!(
            "{} ({})",
            escape::line(&decided.tool),
            decided.caller.as_str()
        ),
    );
    row("verdict", &shown(&decided));
    row("rule", &dash(decided.rule.as_deref()));
    row("reason", &dash(decided.reason.as_deref()));
    row("matching rules", &or_dash(&list(&decided.rules)));
    if decided.labels.is_empty() {
        row("labels", "-");
    } else {
        outln!("labels:");
        let names: Vec<String> = decided
            .labels
            .iter()
            .map(|label| escape::line(&label.label))
            .collect();
        let width = names
            .iter()
            .map(|name| name.chars().count())
            .max()
            .unwrap_or(0);
        for (label, name) in decided.labels.iter().zip(&names) {
            let entry = label
                .entry
                .as_deref()
                .map(|entry| format!(" ({})", escape::line(entry)))
                .unwrap_or_default();
            outln!(
                "  {name:<width$}  {:<6}  from {}{entry}",
                label.kind.as_str(),
                label.from
            );
        }
    }
    row("run calls", &decided.run_calls.to_string());
    row("run taint", &or_dash(&list(&decided.run_taint)));
    // GAT-005 (#281) has not landed: the gate does not read it yet.
    row(
        "conversation taint",
        &format!(
            "{} (not read until GAT-005)",
            or_dash(&list(&decided.conversation_taint))
        ),
    );
    if !decided.budgets.is_empty() {
        let budgets: Vec<String> = decided
            .budgets
            .iter()
            .map(|used| match (used.spent, used.rate) {
                // Ruling on #212: a fixture has no clock, so no reset time.
                (true, true) => format!(
                    "{} (spent; its reset time is not shown in fixtures)",
                    escape::line(&used.id)
                ),
                (true, false) => format!("{} (spent)", escape::line(&used.id)),
                (false, _) => format!(
                    "{} ({} of {})",
                    escape::line(&used.id),
                    used.count,
                    used.limit
                ),
            })
            .collect();
        row("budgets", &budgets.join(", "));
    }
    match decided.approved {
        Some(Approved::Used) => row("approved", "used: the ask is allowed"),
        Some(Approved::NotUsed(verdict)) => row(
            "approved",
            &format!("not used (verdict was {})", verdict.as_str()),
        ),
        None => {}
    }
    // The approval the deciding record carries: the gate's own answer to
    // the fixture's approval (I4 in the review of #276).
    if let Some(approval) = decided.approval_id.as_deref() {
        row("approval", &escape::line(approval));
    }
    row("policy", &escape::line(&policy));
    row("policy hash", &decided.policy_hash);
    ExitCode::SUCCESS
}

/// The verdict, with its code when it has one: `deny (denied_by_rule)`.
fn shown(decided: &Decided) -> String {
    match &decided.code {
        Some(code) => format!("{} ({})", decided.verdict.as_str(), escape::line(code)),
        None => decided.verdict.as_str().to_owned(),
    }
}

/// `items`, escaped, comma-separated.
fn list(items: &[String]) -> String {
    items
        .iter()
        .map(|item| escape::line(item))
        .collect::<Vec<_>>()
        .join(", ")
}

fn or_dash(text: &str) -> String {
    if text.is_empty() {
        "-".to_owned()
    } else {
        text.to_owned()
    }
}
