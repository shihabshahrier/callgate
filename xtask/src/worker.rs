//! Checks of how `callgate-worker` ships (decision on #112):
//!
//! - `cargo xtask worker-deps`: the worker's normal dependency closure, on
//!   every target, is exactly the allowlist in `xtask/data/worker-dependencies.txt`
//!   (ADR-006: the worker links the interpreter and the protocol, nothing that
//!   reaches a network or a secret store). A crate on the forbidden list
//!   fails even when someone allowlists it.
//! - `cargo xtask typecheck-deps`: the same for the type checker
//!   (`callgate-typecheck`, EXE-005), against
//!   `xtask/data/typecheck-dependencies.txt` and the same forbidden list (the
//!   rulings on #228).
//! - `cargo xtask install-check`: `cargo install --path crates/callgate-cli`
//!   into a temporary root installs both `callgate` and `callgate-worker`, and
//!   the installed `callgate serve` runs a script through `execute_code`,
//!   finding the worker next to itself (no `CALLGATE_WORKER`).

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, ExitCode, Stdio};

use serde_json::{Value, json};

/// Crates the worker must never depend on, allowlisted or not: networking,
/// TLS, HTTP, databases, secret stores and callgate's own host crates.
const FORBIDDEN: &[&str] = &[
    "tokio",
    "mio",
    "socket2",
    "hyper",
    "h2",
    "http",
    "reqwest",
    "ureq",
    "rustls",
    "native-tls",
    "openssl",
    "openssl-sys",
    "ring",
    "aws-lc-rs",
    "aws-lc-sys",
    "sqlx",
    "rusqlite",
    "libsqlite3-sys",
    "keyring-core",
    "zbus",
    "secrecy",
    "rmcp",
    "callgate",
    "callgate-mcp",
    "callgate-gate",
    "callgate-journal",
    "callgate-secrets",
    "callgate-exec",
];

/// The allowlist file's crate names (comments and blank lines skipped).
pub(crate) fn allowlist(text: &str) -> BTreeSet<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

/// `cargo tree --format {p}` lines as crate names.
pub(crate) fn tree_names(text: &str, own: &str) -> BTreeSet<String> {
    text.lines()
        .filter_map(|line| line.split_whitespace().next())
        .filter(|name| !name.is_empty() && *name != own)
        .map(str::to_owned)
        .collect()
}

/// A sandboxed process whose dependency closure is held to an allowlist.
pub(crate) struct Closure {
    /// The command's name, as `cargo xtask` takes it.
    pub(crate) command: &'static str,
    /// The package.
    pub(crate) package: &'static str,
    /// The allowlist, from the workspace root.
    pub(crate) file: &'static str,
    /// What it is, in messages.
    pub(crate) what: &'static str,
}

/// The worker's closure (ADR-006).
pub(crate) const WORKER: Closure = Closure {
    command: "worker-deps",
    package: "callgate-worker",
    file: "xtask/data/worker-dependencies.txt",
    what: "worker",
};

/// The type checker's closure (EXE-005; the rulings on #228).
pub(crate) const TYPECHECK: Closure = Closure {
    command: "typecheck-deps",
    package: "callgate-typecheck",
    file: "xtask/data/typecheck-dependencies.txt",
    what: "type checker",
};

/// What is wrong with the worker's `used` against `allowed`: crates not
/// allowlisted, forbidden crates, and allowlist entries no longer used.
#[cfg(test)]
pub(crate) fn dependency_problems(
    used: &BTreeSet<String>,
    allowed: &BTreeSet<String>,
) -> Vec<String> {
    closure_problems(&WORKER, used, allowed)
}

/// What is wrong with `closure`'s `used` against `allowed`: crates not
/// allowlisted, forbidden crates, and allowlist entries no longer used.
pub(crate) fn closure_problems(
    closure: &Closure,
    used: &BTreeSet<String>,
    allowed: &BTreeSet<String>,
) -> Vec<String> {
    let Closure { file, what, .. } = closure;
    let mut problems = Vec::new();
    for name in used {
        if FORBIDDEN.contains(&name.as_str())
            || name.starts_with("sqlx-")
            || name.starts_with("rustls-")
        {
            problems.push(format!("{name}: forbidden in the {what} (ADR-006)"));
        } else if !allowed.contains(name) {
            problems.push(format!(
                "{name}: not in {file}; a new {what} dependency needs the architect's approval"
            ));
        }
    }
    for name in allowed.difference(used) {
        problems.push(format!(
            "{name}: listed in {file} but no longer used; remove it"
        ));
    }
    problems
}

pub(crate) fn deps(root: &Path) -> ExitCode {
    closure_deps(root, &WORKER)
}

/// `cargo xtask <closure.command>`: `closure`'s package's normal
/// dependencies, on every target, are exactly its allowlist.
pub(crate) fn closure_deps(root: &Path, closure: &Closure) -> ExitCode {
    let Closure {
        command,
        package,
        file,
        ..
    } = closure;
    let allowed = match std::fs::read_to_string(root.join(file)) {
        Ok(text) => allowlist(&text),
        Err(error) => {
            eprintln!("{command}: {file}: {error}");
            return ExitCode::FAILURE;
        }
    };
    let output = Command::new(env!("CARGO"))
        .args([
            "tree", "--locked", "-p", package, "-e", "normal", "--target", "all", "--prefix",
            "none", "--format", "{p}",
        ])
        .current_dir(root)
        .output();
    let output = match output {
        Ok(output) if output.status.success() => output,
        Ok(output) => {
            eprintln!(
                "{command}: cargo tree failed: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            return ExitCode::FAILURE;
        }
        Err(error) => {
            eprintln!("{command}: cargo tree: {error}");
            return ExitCode::FAILURE;
        }
    };
    let used = tree_names(&String::from_utf8_lossy(&output.stdout), package);
    let problems = closure_problems(closure, &used, &allowed);
    if problems.is_empty() {
        println!("{command}: ok: {} crates, all allowlisted", used.len());
        ExitCode::SUCCESS
    } else {
        for problem in &problems {
            println!("{command}: {problem}");
        }
        ExitCode::FAILURE
    }
}

/// The `output` of a successful `execute_code` answer, or why there is none.
pub(crate) fn script_output(answer: &Value) -> Result<String, String> {
    if let Some(error) = answer.get("error") {
        return Err(format!("JSON-RPC error: {error}"));
    }
    let result = answer.get("result").ok_or("no result")?;
    if result.get("isError") == Some(&Value::Bool(true)) {
        return Err(format!("the script failed: {result}"));
    }
    result["structuredContent"]["output"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| format!("no structuredContent.output: {result}"))
}

pub(crate) fn install(root: &Path) -> ExitCode {
    match install_check(root) {
        Ok(()) => {
            println!(
                "install-check: ok: callgate, callgate-worker, callgate-schema-worker and \
                 callgate-typecheck installed, and execute_code runs"
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            println!("install-check: FAIL: {error}");
            ExitCode::FAILURE
        }
    }
}

fn install_check(root: &Path) -> Result<(), String> {
    let work = root.join("target/install-check");
    let _ = std::fs::remove_dir_all(&work);
    let prefix = work.join("root");
    // `callgate-cli` ships `callgate` and `callgate-worker`; the schema
    // worker is `callgate-schema`'s, the only crate that links `jsonschema`
    // (#347, ADR-019), so a crates.io install takes both crates.
    for path in ["crates/callgate-cli", "crates/callgate-schema"] {
        let status = Command::new(env!("CARGO"))
            .args(["install", "--locked", "--debug", "--path", path, "--root"])
            .arg(&prefix)
            .current_dir(root)
            .status()
            .map_err(|e| format!("cargo install {path}: {e}"))?;
        if !status.success() {
            return Err(format!("cargo install {path} failed ({status})"));
        }
    }
    let bin = prefix.join("bin");
    for name in crate::package::BINARIES {
        let path = bin.join(format!("{name}{}", std::env::consts::EXE_SUFFIX));
        if !path.is_file() {
            return Err(format!(
                "cargo install did not install {name} (looked for {})",
                path.display()
            ));
        }
    }

    let project = work.join("project");
    std::fs::create_dir_all(&project).map_err(|e| format!("{}: {e}", project.display()))?;
    std::fs::write(
        project.join("callgate.toml"),
        format!(
            "version = 1\n\n[expose]\nmode = \"code\"\n\n[journal]\nstore = {:?}\n",
            format!("sqlite:{}", project.join("journal.db").display())
        ),
    )
    .map_err(|e| format!("write callgate.toml: {e}"))?;

    let mut serve = Command::new(bin.join(format!("callgate{}", std::env::consts::EXE_SUFFIX)))
        .args(["serve", "--stdio"])
        .current_dir(&project)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap_or_default())
        .env("HOME", &project)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("start the installed callgate serve: {e}"))?;
    let mut input = serve.stdin.take().ok_or("no stdin")?;
    let mut output = BufReader::new(serve.stdout.take().ok_or("no stdout")?);
    let mut send = |message: Value| -> Result<(), String> {
        writeln!(input, "{message}").map_err(|e| format!("write to serve: {e}"))
    };
    let mut answer = |id: u64| -> Result<Value, String> {
        let mut line = String::new();
        loop {
            line.clear();
            if output
                .read_line(&mut line)
                .map_err(|e| format!("read from serve: {e}"))?
                == 0
            {
                return Err("serve closed its stdout".into());
            }
            let message: Value = serde_json::from_str(&line)
                .map_err(|e| format!("serve wrote a line that is not JSON ({e}): {line:?}"))?;
            if message.get("id") == Some(&json!(id)) {
                return Ok(message);
            }
        }
    };
    let result = (|| {
        send(
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-11-25", "capabilities": {},
            "clientInfo": {"name": "callgate-install-check", "version": "0"}}}),
        )?;
        answer(1)?;
        send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))?;
        send(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                    "params": {"name": "execute_code", "arguments": {"code": "print(1 + 1)"}}}))?;
        let output = script_output(&answer(2)?)?;
        if output == "2\n" {
            Ok(())
        } else {
            Err(format!("execute_code printed {output:?}, not \"2\\n\""))
        }
    })();
    let _ = serve.kill();
    let _ = serve.wait();
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|n| (*n).to_owned()).collect()
    }

    #[test]
    fn the_allowlist_skips_comments_and_blank_lines() {
        assert_eq!(
            allowlist("# a comment\n\nmonty\n  serde  \n"),
            set(&["monty", "serde"])
        );
    }

    #[test]
    fn tree_lines_become_crate_names() {
        let text = "callgate-worker v0.0.1 (/repo/crates/callgate-worker)\nmonty v1.4.0\nserde v1.0.229\nmonty v1.4.0\n";
        assert_eq!(
            tree_names(text, "callgate-worker"),
            set(&["monty", "serde"])
        );
    }

    #[test]
    fn a_new_dependency_fails_until_allowlisted() {
        let allowed = set(&["monty", "serde"]);
        assert!(dependency_problems(&set(&["monty", "serde"]), &allowed).is_empty());
        let problems = dependency_problems(&set(&["monty", "serde", "left-pad"]), &allowed);
        assert!(
            matches!(&problems[..], [p] if p.starts_with("left-pad: not in")),
            "{problems:?}"
        );
    }

    #[test]
    fn forbidden_crates_fail_even_when_allowlisted() {
        for name in [
            "tokio",
            "reqwest",
            "rustls",
            "rustls-pki-types",
            "sqlx-core",
            "keyring-core",
            "callgate-secrets",
        ] {
            let used = set(&["monty", name]);
            let allowed = set(&["monty", name]);
            let problems = dependency_problems(&used, &allowed);
            assert!(
                problems
                    .iter()
                    .any(|p| p.starts_with(&format!("{name}: forbidden"))),
                "{name}: {problems:?}"
            );
        }
    }

    #[test]
    fn an_unused_allowlist_entry_fails() {
        let problems = dependency_problems(&set(&["monty"]), &set(&["monty", "gone"]));
        assert!(
            matches!(&problems[..], [p] if p.starts_with("gone: listed")),
            "{problems:?}"
        );
    }

    #[test]
    fn the_answer_must_be_a_successful_script() {
        let ok = json!({"jsonrpc": "2.0", "id": 2, "result": {
            "content": [], "structuredContent": {"output": "2\n"}}});
        assert_eq!(script_output(&ok), Ok("2\n".into()));
        for bad in [
            json!({"jsonrpc": "2.0", "id": 2, "error": {"code": -32601, "message": "nope"}}),
            json!({"jsonrpc": "2.0", "id": 2, "result": {"isError": true, "content": []}}),
            json!({"jsonrpc": "2.0", "id": 2, "result": {"content": []}}),
        ] {
            assert!(script_output(&bad).is_err(), "{bad}");
        }
    }
}
