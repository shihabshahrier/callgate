//! GAT-002 (#297), rule 5 of the protected paths, read from a working
//! directory or a home that lies in a protected directory: then every
//! relative path, and every path from `~`, lies in it too, whatever the
//! text holds.

use callgate_gate::ProtectedPaths;

/// The protected paths, read from `cwd`, with `~` as `home`.
fn paths(cwd: &str, home: &str) -> ProtectedPaths {
    ProtectedPaths::new(
        [
            "/p/callgate.toml".to_owned(),
            "/p/state/journal.db".to_owned(),
        ],
        ["/p/state".to_owned(), "/p/secrets".to_owned()],
        cwd.to_owned(),
        Some(home.to_owned()),
    )
}

/// Checks `named` are refused and `free` are not, listing every miss.
fn judged(paths: &ProtectedPaths, named: &[&str], free: &[&str]) {
    let mut wrong = Vec::new();
    for text in named {
        if !paths.names(text) {
            wrong.push(format!("not named: {text:?}"));
        }
    }
    for text in free {
        if paths.names(text) {
            wrong.push(format!("named: {text:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn gat_002_rule_5_a_relative_path_is_read_from_a_working_directory_that_is_protected() {
    judged(
        &paths("/p/state", "/home/u"),
        &["x", "./a", "a/b"],
        &["../notes/x", "/w/x"],
    );
}

#[test]
fn gat_002_rule_5_a_path_from_home_is_read_from_a_home_that_is_protected() {
    judged(&paths("/w", "/p/secrets/u"), &["~/x", "~"], &["x", "/w/x"]);
}
