//! GAT-003 criterion 11 (ruling 3 on #207): label resolution and decisions
//! do no I/O and read no clock. A `clippy.toml` in `callgate-policy` and in
//! `callgate-gate` makes that a check: its `disallowed-methods` and
//! `disallowed-types` cover the entry points to the clock, the file system,
//! the network, the environment and randomness, and CI's clippy job refuses
//! any use of them. The gate gets time only from the host's `Clock` (#206
//! ruling 1) and does I/O only through `Store`.

use std::path::{Path, PathBuf};

/// The crates whose code decides calls.
const CRATES: [&str; 2] = ["callgate-policy", "callgate-gate"];

/// Every path a `clippy.toml` names: the strings in it that contain `::`.
fn named_paths(text: &str) -> Vec<String> {
    let mut paths = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find('"') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('"') else { break };
        let quoted = &after[..end];
        if quoted.contains("::") {
            paths.push(quoted.to_owned());
        }
        rest = &after[end + 1..];
    }
    paths
}

fn crate_dir(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .join(name)
}

/// Whether the crate's `[dependencies]` (not its dev-dependencies) name
/// `dependency`.
fn depends_on(manifest: &str, dependency: &str) -> bool {
    let Some(start) = manifest.find("[dependencies]") else {
        return false;
    };
    let section = &manifest[start + "[dependencies]".len()..];
    let section = section.find("\n[").map_or(section, |end| &section[..end]);
    section.lines().any(|line| {
        line.trim_start().starts_with(&format!("{dependency} "))
            || line.trim_start().starts_with(&format!("{dependency}."))
    })
}

#[test]
fn gat_003_the_deciding_crates_forbid_clocks_and_io() {
    for name in CRATES {
        let dir = crate_dir(name);
        let path = dir.join("clippy.toml");
        let text = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("{name} needs a clippy.toml ({}): {e}", path.display()));
        assert!(
            text.contains("disallowed-methods"),
            "{name}'s clippy.toml has no `disallowed-methods`"
        );
        let paths = named_paths(&text);
        for exact in ["std::time::SystemTime::now", "std::time::Instant::now"] {
            assert!(
                paths.iter().any(|p| p == exact),
                "{name}'s clippy.toml does not disallow `{exact}`: {paths:?}"
            );
        }
        let manifest = std::fs::read_to_string(dir.join("Cargo.toml")).expect("Cargo.toml");
        let mut prefixes = vec!["std::fs::", "std::net::", "std::env::"];
        if depends_on(&manifest, "tokio") {
            prefixes.extend(["tokio::fs::", "tokio::net::"]);
        }
        if depends_on(&manifest, "rand") {
            prefixes.push("rand::");
        }
        if depends_on(&manifest, "chrono") {
            prefixes.push("chrono::Utc::now");
        }
        for prefix in prefixes {
            assert!(
                paths.iter().any(|p| p.starts_with(prefix)),
                "{name}'s clippy.toml disallows nothing under `{prefix}`: {paths:?}"
            );
        }
    }
}

#[test]
fn gat_003_named_paths_reads_both_clippy_forms() {
    let text = r#"
disallowed-methods = [
    "std::time::SystemTime::now",
    { path = "std::time::Instant::now", reason = "the host's Clock" },
]
disallowed-types = ["std::fs::File"]
"#;
    assert_eq!(
        named_paths(text),
        [
            "std::time::SystemTime::now",
            "std::time::Instant::now",
            "std::fs::File"
        ]
    );
}
