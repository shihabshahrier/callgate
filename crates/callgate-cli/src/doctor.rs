//! `callgate doctor` (DX-005): the facade's config, sandbox, servers,
//! secrets and policy checks, then the clients' wiring, one line each, or
//! with `--json` one document. Exit 0 when nothing fails, 1 otherwise.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use callgate::doctor::{self, Check, Status};
use clap::{Arg, ArgMatches, Command, value_parser};
use serde_json::{Value, json};

use crate::{Output, codes, escape, init};

const DOCTOR_HELP: &str = "\
Checks, in order: config (found as for every command: --config FILE,
$CALLGATE_CONFIG, ./callgate.toml, then the user config directory, and valid as
`callgate check` validates it), sandbox (a real worker starts, refuses the
sandbox probes and runs a trivial script, and the type checker checks one),
servers (each starts and lists its tools within --timeout), secrets (every
secret: reference is in its backend, by name), policy (the rules compile, the
presets' among them, and an allow rule of yours on every tool without `when`
warns) and client_wiring (Claude Code and Cursor point at callgate). Each is
ok, warn or fail, with a fix; the servers, secrets and policy checks are skip
without a valid config. Secret values are never printed.

Exit status:
  0  nothing failed (warnings allowed)
  1  a check failed
  2  usage error";

/// `callgate doctor`'s command line.
pub(crate) fn command() -> Command {
    Command::new("doctor")
        .about("Check the config, the sandbox, the servers, the secrets, the policy and the clients' wiring")
        .arg(
            Arg::new("config")
                .long("config")
                .value_name("FILE")
                .value_parser(value_parser!(PathBuf))
                .help("The config file [default: see below]"),
        )
        .arg(
            Arg::new("timeout")
                .long("timeout")
                .value_name("DURATION")
                .allow_hyphen_values(true)
                .value_parser(parse_timeout)
                .default_value("10s")
                .help("How long each server has to start and answer, from 1s to 60s"),
        )
        .after_help(DOCTOR_HELP)
}

/// `--timeout`: a duration from 1 s to 60 s (decision on #42).
fn parse_timeout(text: &str) -> Result<Duration, String> {
    let bounds = format!(
        "must be a duration from {}s to {}s, such as 10s",
        doctor::MIN_TIMEOUT.as_secs(),
        doctor::MAX_TIMEOUT.as_secs()
    );
    // Whole seconds or minutes, as config durations write them: `10s`, `1m`.
    let (digits, scale) = if let Some(digits) = text.strip_suffix('s') {
        if digits.ends_with('m') {
            return Err(bounds);
        }
        (digits, 1)
    } else if let Some(digits) = text.strip_suffix('m') {
        (digits, 60)
    } else {
        return Err(bounds);
    };
    if !digits.starts_with(|c: char| ('1'..='9').contains(&c))
        || !digits.chars().all(|c| c.is_ascii_digit())
    {
        return Err(bounds);
    }
    let duration = digits
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(scale))
        .map(Duration::from_secs)
        .ok_or_else(|| bounds.clone())?;
    if (doctor::MIN_TIMEOUT..=doctor::MAX_TIMEOUT).contains(&duration) {
        Ok(duration)
    } else {
        Err(bounds)
    }
}

/// `callgate doctor`.
/// The secrets check, with whether `env`-backend secrets were kept out of
/// callgate's exec-time environment (#312): `details.environment` is
/// `scrubbed` when `CALLGATE_SECRET_*` variables were set and doctor
/// re-execed without them (and, on Linux, found none left in
/// `/proc/self/environ`), as `serve` and `tools` do, with how many in
/// `details.environment_variables`; or `none_set`.
#[cfg(unix)]
fn report_scrub(checks: &mut [Check], scrub: crate::reexec::Scrub) {
    let Some(check) = checks.iter_mut().find(|check| check.name == "secrets") else {
        return;
    };
    if let Value::Object(details) = &mut check.details {
        details.insert("environment".into(), json!(scrub.as_str()));
        if let crate::reexec::Scrub::HandedOver(count) = scrub {
            details.insert("environment_variables".into(), json!(count));
        }
    }
    if let crate::reexec::Scrub::HandedOver(_) = scrub {
        check
            .message
            .push_str("; kept out of callgate's exec-time environment");
    }
}

pub(crate) fn run(args: &ArgMatches, output: Output) -> ExitCode {
    let error = output.label("error");
    // Doctor starts the servers too: no env-backend secret stays in its
    // exec-time environment (#312), and the secrets check says whether
    // there was one to keep out.
    #[cfg(unix)]
    let scrub = match crate::reexec::without_env_secrets() {
        Ok(scrub) => Some(scrub),
        Err(message) => {
            let message =
                format!("cannot keep the env-backend secrets out of its environment: {message}");
            if output.json {
                let document = json!({"error": {"code": codes::IO_ERROR, "message": message}});
                outln!("{}", escape::json(&document.to_string()));
            } else {
                errln!("callgate doctor: {error}: {message}");
            }
            return ExitCode::FAILURE;
        }
    };
    #[cfg(not(unix))]
    let scrub: Option<()> = None;
    let cwd = match std::env::current_dir() {
        Ok(cwd) => cwd,
        Err(err) => {
            errln!("callgate doctor: {error}: cannot read the current directory: {err}");
            return ExitCode::FAILURE;
        }
    };
    let timeout = args
        .get_one::<Duration>("timeout")
        .copied()
        .unwrap_or(doctor::DEFAULT_TIMEOUT);
    let flag = args.get_one::<PathBuf>("config").map(PathBuf::as_path);
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            errln!("callgate doctor: {error}: cannot start the async runtime: {err}");
            return ExitCode::FAILURE;
        }
    };
    // Ctrl-C or SIGTERM stops the checks (#138). The servers they started
    // are in process groups of their own, so the signal does not reach
    // them: dropping the checks closes their input, and every group is
    // ended before doctor exits 130 (143 on SIGTERM).
    let checks = runtime.block_on(async {
        tokio::select! {
            checks = doctor::checks(flag, &cwd, timeout) => Ok(checks),
            stop = crate::stop_signal() => Err(stop),
        }
    });
    let mut checks = match checks {
        Ok(checks) => checks,
        Err(stop) => {
            runtime.block_on(callgate::stop_all_servers());
            // A check's blocking task (a keychain read) must not hold the
            // exit.
            runtime.shutdown_background();
            let message = format!(
                "stopped by {}; the servers it started were stopped",
                stop.name()
            );
            if output.json {
                let document = json!({
                    "error": { "code": codes::INTERRUPTED, "message": message },
                });
                outln!("{document}");
            } else {
                errln!("callgate doctor: {error}: {message}");
            }
            return ExitCode::from(stop.status());
        }
    };
    // A secrets read that ran past `--timeout` can still hold a blocking
    // thread (#133); dropping the runtime would wait for it.
    runtime.shutdown_background();
    #[cfg(unix)]
    if let Some(scrub) = scrub {
        report_scrub(&mut checks, scrub);
    }
    #[cfg(not(unix))]
    let _ = scrub;
    checks.push(wiring_check(&cwd));
    let failed: Vec<&str> = checks
        .iter()
        .filter(|check| check.status == Status::Fail)
        .map(|check| check.name)
        .collect();
    if output.json {
        let all: Vec<Value> = checks.iter().map(Check::json).collect();
        let mut document = json!({ "checks": all });
        // DX-001 (#108): a failing `--json` command has the error document.
        if !failed.is_empty() {
            let noun = if failed.len() == 1 { "check" } else { "checks" };
            document["error"] = json!({
                "code": codes::CHECKS_FAILED,
                "message": format!("{} {noun} failed: {}", failed.len(), failed.join(", ")),
            });
        }
        outln!("{}", escape::json(&document.to_string()));
    } else if output.quiet {
        // Only what needs attention, on stderr.
        for check in checks
            .iter()
            .filter(|c| matches!(c.status, Status::Warn | Status::Fail))
        {
            err!("{}", line(check, output));
        }
    } else {
        for check in &checks {
            out!("{}", line(check, output));
        }
    }
    if failed.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// One check as text: its status, name and message, then its fix. The
/// message and the fix quote what servers, configs and clients' files
/// hold, so both are escaped, newlines too: each is shown on one line, and
/// must not start another (#133).
fn line(check: &Check, output: Output) -> String {
    let status = check.status.as_str();
    let shown = match check.status {
        Status::Fail => output.label_as("error", status),
        Status::Warn => output.label_as("warning", status),
        Status::Ok | Status::Skip => status.to_owned(),
    };
    let pad = " ".repeat(5usize.saturating_sub(status.len()));
    let mut out = format!(
        "{shown}{pad} {:<14} {}\n",
        check.name,
        escape::line(&check.message)
    );
    if let Some(fix) = &check.fix {
        let _ = writeln!(out, "      fix: {}", escape::line(fix));
    }
    out
}

/// Claude Code and Cursor point at callgate (`callgate init` wires them),
/// and each entry that names its config names one `serve` starts with
/// (#189).
fn wiring_check(cwd: &Path) -> Check {
    let Some(home) = init::home() else {
        return Check::new(
            "client_wiring",
            Status::Warn,
            "the home directory is not known (HOME is not set), so the clients' configs \
             cannot be found",
        )
        .fix("set HOME, then run `callgate doctor` again");
    };
    let shown = |path: &Path| match path.strip_prefix(&home) {
        Ok(rest) => format!("~/{}", rest.display()),
        Err(_) => doctor::shown(path, cwd),
    };
    let clients = init::wiring(&home, cwd);
    let mut parts = Vec::new();
    let mut fixes = Vec::new();
    let mut status = Status::Ok;
    let mut details = Vec::new();
    for client in &clients {
        let wired: Vec<String> = client.wired.iter().map(|p| shown(p)).collect();
        // Each named config, and why its `serve` would not start, if so. A
        // relative path is not judged: the client resolves it from the
        // directory it starts `serve` in, which doctor cannot know (#194).
        let named: Vec<(String, String, Option<String>, bool)> = client
            .named
            .iter()
            .map(|(file, config)| {
                let path = Path::new(config);
                if path.is_relative() {
                    (shown(file), config.clone(), None, true)
                } else {
                    (
                        shown(file),
                        shown(path),
                        doctor::config_problem(path),
                        false,
                    )
                }
            })
            .collect();
        let relative: Vec<String> = client
            .named
            .iter()
            .filter(|(_, config)| Path::new(config).is_relative())
            .map(|(file, config)| {
                format!(
                    "its entry in {} names {config}, a relative path, which depends on the \
                     directory the client starts `serve` in",
                    shown(file)
                )
            })
            .collect();
        let broken: Vec<String> = named
            .iter()
            .filter_map(|(file, config, problem, _)| {
                let problem = problem.as_ref()?;
                Some(format!(
                    "its entry in {file} names {config}, which {problem}"
                ))
            })
            .collect();
        let unwired: Vec<String> = client
            .unwired
            .iter()
            .map(|(path, name)| format!("{name} in {}", shown(path)))
            .collect();
        let unreadable: Vec<String> = client
            .unreadable
            .iter()
            .map(|(path, why)| format!("{}: {why}", shown(path)))
            .collect();
        details.push(json!({
            "client": client.client, "wired": wired, "not_wired": unwired,
            "unreadable": unreadable,
            "configs": named.iter().map(|(file, config, problem, relative)| json!({
                "file": file, "config": config, "problem": problem, "relative": relative,
            })).collect::<Vec<_>>(),
        }));
        // Each problem of the client is reported, with its fix, whatever
        // else is wrong with it (#195): a config its entry names, servers it
        // runs itself, files that cannot be read.
        let mut problems = false;
        if !broken.is_empty() {
            problems = true;
            status = Status::Fail;
            parts.push(format!(
                "{} cannot start callgate: {}",
                client.client,
                broken.join("; ")
            ));
            fixes.push(format!(
                "restore the config, or wire {} to another: `callgate init --undo`, then \
                 `callgate init --client {} --config <FILE>`",
                client.client, client.flag
            ));
        }
        if !relative.is_empty() {
            problems = true;
            status = worse(status, Status::Warn);
            parts.push(format!(
                "{} may not start callgate: {}",
                client.client,
                relative.join("; ")
            ));
            fixes.push(format!(
                "give the entry an absolute path: `callgate init --undo`, then `callgate init \
                 --client {} --config <absolute path>`",
                client.flag
            ));
        }
        if !unwired.is_empty() {
            problems = true;
            status = worse(status, Status::Warn);
            parts.push(format!(
                "{} is not wired to callgate: it runs {} itself",
                client.client,
                unwired.join(", ")
            ));
            fixes.push(format!(
                "run `callgate init --client {}` to import them and point {} at callgate",
                client.flag, client.client
            ));
        }
        if !unreadable.is_empty() {
            problems = true;
            status = worse(status, Status::Warn);
            parts.push(format!(
                "{}'s config cannot be read: {}",
                client.client,
                unreadable.join("; ")
            ));
            fixes.push(format!(
                "fix the file, then run `callgate init --client {}`",
                client.flag
            ));
        }
        if !problems {
            if wired.is_empty() {
                parts.push(format!("{}: no MCP config found", client.client));
            } else {
                parts.push(format!(
                    "{} points at callgate ({})",
                    client.client,
                    wired.join(", ")
                ));
            }
        }
    }
    let mut check = Check::new("client_wiring", status, parts.join("; "))
        .details(json!({ "clients": details }));
    if !fixes.is_empty() {
        check = check.fix(fixes.join("; "));
    }
    check
}

/// The worse of two statuses for one check: `fail` over `warn` over `ok`.
fn worse(a: Status, b: Status) -> Status {
    let rank = |status: Status| match status {
        Status::Ok | Status::Skip => 0,
        Status::Warn => 1,
        Status::Fail => 2,
    };
    if rank(b) > rank(a) { b } else { a }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dx_005_the_timeout_is_whole_seconds_from_1_to_60() {
        assert_eq!(parse_timeout("1s"), Ok(Duration::from_secs(1)));
        assert_eq!(parse_timeout("60s"), Ok(Duration::from_secs(60)));
        assert_eq!(parse_timeout("1m"), Ok(Duration::from_secs(60)));
        for bad in ["0s", "61s", "500ms", "soon", "-1s", "2m", ""] {
            assert!(parse_timeout(bad).is_err(), "{bad}");
        }
    }
}
