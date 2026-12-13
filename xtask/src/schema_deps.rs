//! `cargo xtask schema-deps` (#347, ADR-019, point 5 and criterion 8):
//! the schema library never runs on a server's schema in callgate's own
//! process, by structure, not by care. Neither `callgate` nor
//! `callgate-cli` may link `jsonschema` (their normal dependencies, on
//! every target): only `callgate-schema`, the schema worker's crate, does.
//! Dev-dependencies (tests that check callgate's own schemas) do not count.

use std::path::Path;
use std::process::{Command, ExitCode};

/// The crates whose process holds what a schema could reach.
pub(crate) const HOSTS: [&str; 2] = ["callgate", "callgate-cli"];

/// The library that runs only in the schema worker.
pub(crate) const LIBRARY: &str = "jsonschema";

/// What is wrong with `host`'s dependency tree (`cargo tree --format {p}`
/// lines): `None` when it does not link [`LIBRARY`].
pub(crate) fn problem(host: &str, tree: &str) -> Option<String> {
    tree.lines()
        .filter_map(|line| line.split_whitespace().next())
        .any(|name| name == LIBRARY)
        .then(|| {
            format!(
                "{host} links {LIBRARY}: the schema library runs only in \
                 callgate-schema-worker (ADR-019); move the use into callgate-schema"
            )
        })
}

/// The problems of every host's tree in the workspace at `root`, with
/// every feature on (F8 of the review of #372): an optional `jsonschema`
/// behind a feature of a host fails it too. `Err` when `cargo tree` fails.
pub(crate) fn check(root: &Path) -> Result<Vec<String>, String> {
    let mut problems = Vec::new();
    for host in HOSTS {
        let output = Command::new(env!("CARGO"))
            .args([
                "tree",
                "--locked",
                "-p",
                host,
                "--all-features",
                "-e",
                "normal",
                "--target",
                "all",
                "--prefix",
                "none",
                "--format",
                "{p}",
            ])
            .current_dir(root)
            .output()
            .map_err(|error| format!("cargo tree: {error}"))?;
        if !output.status.success() {
            return Err(format!(
                "cargo tree -p {host} failed: {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        if let Some(problem) = problem(host, &String::from_utf8_lossy(&output.stdout)) {
            problems.push(problem);
        }
    }
    Ok(problems)
}

pub(crate) fn run(root: &Path) -> ExitCode {
    let problems = match check(root) {
        Ok(problems) => problems,
        Err(error) => {
            eprintln!("schema-deps: {error}");
            return ExitCode::FAILURE;
        }
    };
    if problems.is_empty() {
        println!("schema-deps: ok: neither callgate nor callgate-cli links {LIBRARY}");
        ExitCode::SUCCESS
    } else {
        for problem in &problems {
            println!("schema-deps: {problem}");
        }
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Criterion 8: the check fails when `jsonschema` is in a host's tree,
    /// directly or through any crate, and passes without it.
    #[test]
    fn gat_002_schema_deps_fails_when_a_host_links_jsonschema() {
        let clean = "callgate v0.0.1 (/repo/crates/callgate)\ncallgate-catalog v0.0.1 \
                     (/repo/crates/callgate-catalog)\nserde_json v1.0.154\n";
        assert_eq!(problem("callgate", clean), None);
        let linked = format!("{clean}jsonschema v0.65.0\nreferencing v0.33.0\n");
        let found = problem("callgate", &linked).expect("refused");
        assert!(found.contains("callgate links jsonschema"), "{found}");
        // A crate whose name only starts like it is not it.
        assert_eq!(problem("callgate", "jsonschema-extra v1.0.0\n"), None);
    }

    /// F8 of the review of #372: a host that links `jsonschema` only behind
    /// one of its features fails the check, which reads every feature.
    #[test]
    fn gat_002_schema_deps_reads_every_feature() {
        let dir = tempfile::tempdir().expect("dir");
        let root = dir.path();
        let write = |path: &str, text: &str| {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
            std::fs::write(path, text).expect("write");
        };
        write(
            "Cargo.toml",
            "[workspace]\nmembers = [\"callgate\", \"callgate-cli\", \"jsonschema\"]\n\
             resolver = \"2\"\n",
        );
        write(
            "callgate/Cargo.toml",
            "[package]\nname = \"callgate\"\nversion = \"0.0.1\"\nedition = \"2021\"\n\n\
             [dependencies]\njsonschema = { path = \"../jsonschema\", optional = true }\n\n\
             [features]\nschemas = [\"dep:jsonschema\"]\n",
        );
        write("callgate/src/lib.rs", "");
        write(
            "callgate-cli/Cargo.toml",
            "[package]\nname = \"callgate-cli\"\nversion = \"0.0.1\"\nedition = \"2021\"\n",
        );
        write("callgate-cli/src/lib.rs", "");
        write(
            "jsonschema/Cargo.toml",
            "[package]\nname = \"jsonschema\"\nversion = \"0.0.1\"\nedition = \"2021\"\n",
        );
        write("jsonschema/src/lib.rs", "");
        let locked = Command::new(env!("CARGO"))
            .args(["generate-lockfile", "--offline"])
            .current_dir(root)
            .status()
            .expect("cargo");
        assert!(locked.success(), "generate-lockfile");
        let problems = check(root).expect("cargo tree");
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(
            problems[0].contains("callgate links jsonschema"),
            "{problems:?}"
        );
    }
}
