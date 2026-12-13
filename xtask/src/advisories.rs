//! `cargo xtask advisories --base <rev>` (#343): cargo-deny's `advisories`
//! check (RUSTSEC advisories and yanked crates), apart from its `bans`,
//! `licenses` and `sources`.
//!
//! A new advisory or a yank is an upstream event: it turns every pull
//! request red at once, though none caused it and only a change to the
//! lock can fix it. So a finding fails this check only where it is the
//! change's own:
//!
//! - **a pull request** (`--base` its base): a finding fails when the
//!   change touches dependencies ([`touches_dependencies`]: a `Cargo.lock`,
//!   a `Cargo.toml` or `deny.toml`), as before; otherwise it is printed, as
//!   a warning annotation on GitHub, and the check passes;
//! - **a push to `main`** (`--base` empty, as `ci.yml` passes it when the
//!   event has no base): every finding fails. A red `main` says a lock fix
//!   is needed, and that fix is a change to dependencies, so its own pull
//!   request is held to every finding.
//!
//! The release checklist (docs/launch.md) asks for no finding at the
//! release commit, whatever touched what.

use std::path::Path;
use std::process::{Command, ExitCode};

use serde_json::Value;

/// One finding of cargo-deny's `advisories` check that fails it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Finding {
    /// The RUSTSEC id, or the check's code (`yanked`, `unmaintained`, …).
    pub(crate) id: String,
    /// The crate and version it is about, when cargo-deny names one.
    pub(crate) krate: Option<String>,
    /// cargo-deny's message.
    pub(crate) message: String,
}

impl Finding {
    /// One line: the crate, the id and the message.
    fn line(&self) -> String {
        match &self.krate {
            Some(krate) => format!("{krate}: {} ({})", self.message, self.id),
            None => format!("{} ({})", self.message, self.id),
        }
    }
}

/// What the findings do to this check.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// No finding.
    Clean,
    /// Findings, and they fail it: why.
    Fails(&'static str),
    /// Findings, printed as warnings: why they do not fail it.
    Warns(&'static str),
}

/// What the check decides for `findings`, given whether there is a base
/// (a pull request) and whether the change touches dependencies.
pub(crate) fn verdict(findings: usize, base: bool, touches: bool) -> Verdict {
    match (findings, base, touches) {
        (0, _, _) => Verdict::Clean,
        (_, false, _) => Verdict::Fails("a push to main is held to every finding"),
        (_, true, true) => Verdict::Fails("the change touches dependencies"),
        (_, true, false) => Verdict::Warns(
            "the change touches no dependency, so it did not cause them and cannot fix them",
        ),
    }
}

/// Whether a change to `paths` touches dependencies: a `Cargo.lock` or a
/// `Cargo.toml` anywhere (the workspace's, a crate's, the fuzz crate's), or
/// `deny.toml`.
pub(crate) fn touches_dependencies(paths: &[String]) -> bool {
    paths.iter().any(|path| {
        let name = path.rsplit('/').next().unwrap_or(path);
        matches!(name, "Cargo.lock" | "Cargo.toml" | "deny.toml")
    })
}

/// The findings in `json`, cargo-deny's `--format json` diagnostics (one
/// JSON object a line): each of severity `error`, which fails the check.
pub(crate) fn findings(json: &str) -> Vec<Finding> {
    json.lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|line| line["type"] == "diagnostic")
        .map(|line| line["fields"].clone())
        .filter(|fields| fields["severity"] == "error")
        .map(|fields| {
            let id = fields["advisory"]["id"]
                .as_str()
                .or_else(|| fields["code"].as_str())
                .unwrap_or("advisory")
                .to_owned();
            let krate = fields["graphs"][0]["Krate"].as_object().and_then(|krate| {
                Some(format!(
                    "{} {}",
                    krate.get("name")?.as_str()?,
                    krate.get("version")?.as_str()?
                ))
            });
            Finding {
                id,
                krate,
                message: fields["message"].as_str().unwrap_or_default().to_owned(),
            }
        })
        .collect()
}

/// `text` as GitHub's workflow commands take a value: `%`, CR and LF
/// escaped, so a message from the advisory database is one annotation.
pub(crate) fn escaped(text: &str) -> String {
    text.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

/// The paths a change from `base` (their merge base) to `HEAD` touches,
/// renames as both paths.
fn changed(root: &Path, base: &str) -> Result<Vec<String>, String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(["diff", "--name-only", "--no-renames", "-z"])
        .arg(format!("{base}...HEAD"))
        .output()
        .map_err(|error| format!("cannot run git: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "git cannot diff `{base}...HEAD` (fetch the base first): {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&output.stdout)
        .split('\0')
        .filter(|path| !path.is_empty())
        .map(str::to_owned)
        .collect())
}

/// `cargo xtask advisories --base <rev>`: an empty `rev` is a push to
/// `main`.
pub fn run(root: &Path, base: &str) -> ExitCode {
    let output = match Command::new("cargo")
        .args([
            "deny",
            "--locked",
            "--format",
            "json",
            "check",
            "advisories",
        ])
        .current_dir(root)
        .output()
    {
        Ok(output) => output,
        Err(error) => {
            eprintln!("error: cannot run cargo deny: {error}");
            return ExitCode::FAILURE;
        }
    };
    let found = findings(&String::from_utf8_lossy(&output.stderr));
    if !output.status.success() && found.is_empty() {
        // cargo-deny itself failed (no advisory database, a lock that does
        // not parse): nothing says it is upstream's, so it fails.
        eprintln!("{}", String::from_utf8_lossy(&output.stderr).trim());
        eprintln!("advisories: cargo deny failed without a finding");
        return ExitCode::FAILURE;
    }
    let touches = if base.is_empty() {
        None
    } else {
        match changed(root, base) {
            Ok(paths) => Some(touches_dependencies(&paths)),
            Err(error) => {
                eprintln!("error: {error}");
                return ExitCode::FAILURE;
            }
        }
    };
    match touches {
        None => println!("advisories: a push to main (no base)"),
        Some(true) => println!("advisories: the change from {base} touches dependencies"),
        Some(false) => println!("advisories: the change from {base} touches no dependency"),
    }
    let on_github = std::env::var_os("GITHUB_ACTIONS").is_some_and(|v| v == "true");
    let verdict = verdict(found.len(), touches.is_some(), touches == Some(true));
    let level = match verdict {
        Verdict::Clean => {
            println!("advisories: no finding");
            return ExitCode::SUCCESS;
        }
        Verdict::Fails(_) => "error",
        Verdict::Warns(_) => "warning",
    };
    for finding in &found {
        println!("{level}: {}", finding.line());
        if on_github {
            println!("::{level} title=advisories::{}", escaped(&finding.line()));
        }
    }
    match verdict {
        Verdict::Fails(why) => {
            println!("advisories: {} finding(s), failing: {why}", found.len());
            ExitCode::FAILURE
        }
        Verdict::Warns(why) => {
            println!("advisories: {} finding(s), not failing: {why}", found.len());
            ExitCode::SUCCESS
        }
        Verdict::Clean => ExitCode::SUCCESS,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// cargo-deny 0.20.2's `--format json` output for `main` at 0a85e72,
    /// cut to the fields read, with an advisory line added in the shape
    /// cargo-deny gives one.
    const DENY_JSON: &str = r#"{"fields":{"code":"yanked","graphs":[{"Krate":{"name":"serde","version":"1.0.229"},"parents":[]}],"labels":[],"message":"detected yanked crate (try `cargo update -p serde`)","notes":[],"severity":"error"},"type":"diagnostic"}
{"fields":{"advisory":{"id":"RUSTSEC-2026-0001","title":"a title"},"code":"vulnerability","graphs":[{"Krate":{"name":"serde_json","version":"1.0.154"}}],"message":"a title","severity":"error"},"type":"diagnostic"}
{"fields":{"code":"unmaintained","graphs":[{"Krate":{"name":"old","version":"0.1.0"}}],"message":"is unmaintained","severity":"warning"},"type":"diagnostic"}
not json
{"fields":{"advisories":{"errors":2,"warnings":1}},"type":"summary"}"#;

    #[test]
    fn findings_are_the_errors_with_their_crate_and_id() {
        assert_eq!(
            findings(DENY_JSON),
            [
                Finding {
                    id: "yanked".into(),
                    krate: Some("serde 1.0.229".into()),
                    message: "detected yanked crate (try `cargo update -p serde`)".into(),
                },
                Finding {
                    id: "RUSTSEC-2026-0001".into(),
                    krate: Some("serde_json 1.0.154".into()),
                    message: "a title".into(),
                },
            ]
        );
        assert!(findings("").is_empty());
    }

    #[test]
    fn a_change_touches_dependencies_through_a_lock_a_manifest_or_deny_toml() {
        let paths = |list: &[&str]| list.iter().map(|p| (*p).to_owned()).collect::<Vec<_>>();
        for touching in [
            &["Cargo.lock"][..],
            &["fuzz/Cargo.lock"],
            &["Cargo.toml"],
            &["crates/callgate/Cargo.toml"],
            &["deny.toml"],
            &["docs/a.md", "xtask/Cargo.toml"],
        ] {
            assert!(touches_dependencies(&paths(touching)), "{touching:?}");
        }
        for other in [
            &[][..],
            &["crates/callgate/src/lib.rs"],
            &[
                "docs/Cargo.toml.md",
                "Cargo.lock.bak",
                "rust-toolchain.toml",
            ],
        ] {
            assert!(!touches_dependencies(&paths(other)), "{other:?}");
        }
    }

    #[test]
    fn a_finding_fails_a_push_and_a_change_to_dependencies_and_warns_otherwise() {
        assert_eq!(verdict(0, false, false), Verdict::Clean);
        assert_eq!(verdict(0, true, true), Verdict::Clean);
        assert!(matches!(verdict(2, false, false), Verdict::Fails(_)));
        assert!(matches!(verdict(1, true, true), Verdict::Fails(_)));
        assert!(matches!(verdict(3, true, false), Verdict::Warns(_)));
    }

    #[test]
    fn an_annotation_is_one_line() {
        assert_eq!(escaped("a%b\r\nc::d"), "a%25b%0D%0Ac::d");
    }
}
