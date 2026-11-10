//! TRU-003 (#232), invariant I6: `cargo xtask check-fuzz` fails when a type
//! that implements `callgate_proto::UntrustedParser` has no fuzz target. The
//! rulings on #232:
//!
//! - each target in `fuzz/fuzz_targets/` starts with one or more
//!   `//! fuzzes: <crate>::<Type>` lines;
//! - check-fuzz finds the trait's implementors with `syn` (not text search),
//!   in every crate under `crates/`; `<crate>` is the crate the `impl` is in,
//!   as Rust names it (`-` becomes `_`), and `<Type>` the last segment of the
//!   implementing type's path, so a foreign type marked here is named after
//!   this crate;
//! - the failing case uses a fixture: `xtask/data/check-fuzz/<case>/`, a
//!   tree with `crates/` and `fuzz/fuzz_targets/`, checked with
//!   `check-fuzz --root <dir>`.
//!
//! A target that names no marked type, or names nothing, fails the check
//! too: the map from types to targets stays exact both ways.

use std::path::{Path, PathBuf};
use std::process::Command;

/// What `xtask` printed, and how it exited.
struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

fn xtask(args: &[&str]) -> Run {
    let output = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(args)
        .output()
        .expect("run xtask");
    Run {
        code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

fn fixture(case: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("data/check-fuzz")
        .join(case)
}

fn check(case: &str) -> Run {
    let root = fixture(case);
    xtask(&["check-fuzz", "--root", root.to_str().expect("a UTF-8 path")])
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("the workspace root")
        .to_path_buf()
}

#[test]
fn tru_003_check_fuzz_passes_when_every_marked_type_has_a_target() {
    // Six marked types: by the trait's full path, through `use` with a
    // lifetime in a module of its own, a foreign type, a foreign type
    // marked through the trait's type parameter (`UntrustedParser<Peer>`,
    // #253), a type inside a function body and one inside a method of an
    // impl. Two targets fuzz two each,
    // so a mark check-fuzz did not see would leave a target naming an
    // unmarked type. `Ghost` appears only in a comment, a string and
    // an impl of another trait, so it needs no target.
    let run = check("covered");
    assert_eq!(run.code, Some(0), "{}\n{}", run.stdout, run.stderr);
}

#[test]
fn tru_003_check_fuzz_fails_for_a_marked_type_with_no_target() {
    // Criterion 2: `fixture_parsers::Packet` and `fixture_other::Token` have
    // no target. The failure names both, and nothing that is covered.
    let run = check("missing");
    assert_eq!(run.code, Some(1), "{}\n{}", run.stdout, run.stderr);
    for name in ["fixture_parsers::Packet", "fixture_other::Token"] {
        assert!(
            run.stderr.contains(name),
            "{name} is not named:\n{}",
            run.stderr
        );
    }
    for covered in ["fixture_parsers::Frame", "fixture_parsers::Header", "Ghost"] {
        assert!(
            !run.stderr.contains(covered),
            "{covered} is named, but it needs no target:\n{}",
            run.stderr
        );
    }
}

#[test]
fn tru_003_check_fuzz_fails_for_a_target_naming_no_marked_type() {
    // `gone.rs` says it fuzzes `fixture_parsers::Gone`, which no crate
    // marks: a target for a parser that was renamed or removed.
    let run = check("stale");
    assert_eq!(run.code, Some(1), "{}\n{}", run.stdout, run.stderr);
    for word in ["gone.rs", "fixture_parsers::Gone"] {
        assert!(
            run.stderr.contains(word),
            "{word} is not named:\n{}",
            run.stderr
        );
    }
}

#[test]
fn tru_003_check_fuzz_fails_for_a_target_without_a_fuzzes_line() {
    let run = check("undeclared");
    assert_eq!(run.code, Some(1), "{}\n{}", run.stdout, run.stderr);
    assert!(
        run.stderr.contains("silent.rs") && run.stderr.contains("fuzzes:"),
        "the target and the line it lacks are not named:\n{}",
        run.stderr
    );
}

#[test]
fn tru_003_check_fuzz_refuses_a_renamed_import_of_the_trait() {
    // `use callgate_proto::UntrustedParser as Untrusted;` then
    // `impl Untrusted for Hidden {}`: a mark check-fuzz cannot see by the
    // trait's name, so `Hidden` would need no target. The rename is
    // refused, naming the file and the name the trait hides behind. `Frame`
    // is marked and fuzzed as usual.
    let run = check("aliased");
    assert_eq!(run.code, Some(1), "{}\n{}", run.stdout, run.stderr);
    for word in ["lib.rs", "Untrusted"] {
        assert!(
            run.stderr.contains(word),
            "{word} is not named:\n{}",
            run.stderr
        );
    }
}

#[test]
fn tru_003_check_fuzz_refuses_the_trait_inside_a_macro() {
    // Ruling 3 on #253: check-fuzz does not expand macros, so the trait's
    // name in a `macro_rules!` body (a mark it would expand to, here for
    // `Hidden`) fails, naming its file and line.
    let run = check("macro");
    assert_eq!(run.code, Some(1), "{}\n{}", run.stdout, run.stderr);
    assert!(
        run.stderr.contains("crates/fixture-parsers/src/lib.rs:11"),
        "the macro body's line is not named:\n{}",
        run.stderr
    );
}

#[test]
fn tru_003_check_fuzz_refuses_the_trait_as_a_supertrait() {
    // Ruling 3 on #253: `pub trait Alias: UntrustedParser {}` is a name the
    // marker could hide behind, and fails, naming its file and line.
    let run = check("supertrait");
    assert_eq!(run.code, Some(1), "{}\n{}", run.stdout, run.stderr);
    assert!(
        run.stderr.contains("crates/fixture-parsers/src/lib.rs:8"),
        "the bound's line is not named:\n{}",
        run.stderr
    );
}

#[test]
fn tru_003_check_fuzz_refuses_a_module_from_another_path() {
    // Ruling 3 on #253 closes the class of marks check-fuzz cannot read. A
    // `#[path]` module outside `src/` (here `hidden.rs`, which marks
    // `Hidden`) is a file the walk never reads, so the attribute fails,
    // naming its file and line, as it does in GAT-003's source test (#261).
    let run = check("path");
    assert_eq!(run.code, Some(1), "{}\n{}", run.stdout, run.stderr);
    assert!(
        run.stderr.contains("crates/fixture-parsers/src/lib.rs:47"),
        "the `#[path]` line is not named:\n{}",
        run.stderr
    );
}

#[test]
fn tru_003_check_fuzz_refuses_an_included_file() {
    // `include!` brings in a file the walk never reads as Rust (here
    // `marks.in`, which marks `Included`), so it fails, naming its file and
    // line.
    let run = check("include");
    assert_eq!(run.code, Some(1), "{}\n{}", run.stdout, run.stderr);
    assert!(
        run.stderr.contains("crates/fixture-parsers/src/lib.rs:48"),
        "the `include!` line is not named:\n{}",
        run.stderr
    );
}

#[test]
fn tru_003_check_fuzz_refuses_a_macro_called_by_a_passed_in_name() {
    // Ruling 3 on #253 closes the class of marks check-fuzz cannot read. A
    // `macro_rules!` body that calls a macro whose name is a metavariable
    // (`$m!`) hides which macro it calls: here `bring!(include, ..)`
    // expands to `include!("marks.in")`, which marks `Included`. The body
    // fails, naming its file and line.
    let run = check("macro_include");
    assert_eq!(run.code, Some(1), "{}\n{}", run.stdout, run.stderr);
    assert!(
        run.stderr.contains("crates/fixture-parsers/src/lib.rs:48"),
        "the macro's line is not named:\n{}",
        run.stderr
    );
}

#[test]
fn tru_003_check_fuzz_refuses_an_attribute_passed_into_a_macro() {
    // A `macro_rules!` body that writes an attribute from a metavariable
    // (`#[$a]`) hides which attribute it writes: here
    // `module!(path = "../hidden.rs")` expands to a `#[path]` module outside
    // `src/`, which marks `Hidden`. The body fails, naming its file and line.
    let run = check("macro_path");
    assert_eq!(run.code, Some(1), "{}\n{}", run.stdout, run.stderr);
    assert!(
        run.stderr.contains("crates/fixture-parsers/src/lib.rs:47"),
        "the macro's line is not named:\n{}",
        run.stderr
    );
}

#[test]
fn tru_003_check_fuzz_refuses_an_impl_a_macro_writes_from_a_metavariable() {
    // Ruling R3.1 on #253 ends the series with an allowlist: a
    // `macro_rules!` body that writes an `impl` from a metavariable fails,
    // naming the body's line, whatever the metavariable holds. Here
    // `implement!(core::marker::Unpin)` marks nothing, so only this rule can
    // refuse it.
    let run = check("macro_impl");
    assert_eq!(run.code, Some(1), "{}\n{}", run.stdout, run.stderr);
    assert!(
        run.stderr.contains("crates/fixture-parsers/src/lib.rs:48"),
        "the macro's line is not named:\n{}",
        run.stderr
    );
}

#[test]
fn tru_003_check_fuzz_refuses_a_mod_a_macro_writes_from_a_metavariable() {
    // Ruling R3.1 on #253: a `macro_rules!` body that writes a `mod` from a
    // metavariable fails, naming the body's line. Here `module!(extra)`
    // loads `src/extra.rs`, which marks nothing, so only this rule can
    // refuse it.
    let run = check("macro_mod");
    assert_eq!(run.code, Some(1), "{}\n{}", run.stdout, run.stderr);
    assert!(
        run.stderr.contains("crates/fixture-parsers/src/lib.rs:47"),
        "the macro's line is not named:\n{}",
        run.stderr
    );
}

#[test]
fn tru_003_check_fuzz_passes_on_the_workspace() {
    // Every parser of untrusted input in `crates/` is marked and has a
    // target, and every target names what it fuzzes.
    let run = xtask(&["check-fuzz"]);
    assert_eq!(run.code, Some(0), "{}\n{}", run.stdout, run.stderr);
}

/// The `[[bin]]` names in `fuzz/Cargo.toml`, each with its source file.
fn fuzz_targets() -> Vec<(String, PathBuf)> {
    use toml::de::{DeTable, DeValue};
    let fuzz = workspace_root().join("fuzz");
    let manifest = std::fs::read_to_string(fuzz.join("Cargo.toml")).expect("fuzz/Cargo.toml");
    let manifest = DeTable::parse(&manifest).expect("fuzz/Cargo.toml is TOML");
    let text = |table: &DeTable<'_>, key: &str| match table.get(key).map(|v| v.get_ref()) {
        Some(DeValue::String(text)) => text.to_string(),
        other => panic!("[[bin]] {key}: {other:?}"),
    };
    let Some(DeValue::Array(bins)) = manifest.get_ref().get("bin").map(|v| v.get_ref()) else {
        panic!("fuzz/Cargo.toml has no [[bin]]");
    };
    bins.iter()
        .map(|bin| {
            let DeValue::Table(bin) = bin.get_ref() else {
                panic!("a [[bin]] that is not a table");
            };
            (text(bin, "name"), fuzz.join(text(bin, "path")))
        })
        .collect()
}

#[test]
fn tru_003_every_target_file_is_a_fuzz_bin() {
    // A file in `fuzz_targets/` that no `[[bin]]` builds would pass
    // check-fuzz and never run.
    let built: Vec<PathBuf> = fuzz_targets().into_iter().map(|(_, path)| path).collect();
    let dir = workspace_root().join("fuzz/fuzz_targets");
    let mut unbuilt = Vec::new();
    for entry in std::fs::read_dir(&dir).expect("fuzz/fuzz_targets") {
        let path = entry.expect("an entry").path();
        if path.extension().is_some_and(|e| e == "rs") && !built.contains(&path) {
            unbuilt.push(path);
        }
    }
    assert!(unbuilt.is_empty(), "no [[bin]] builds {unbuilt:?}");
}

#[test]
fn tru_003_every_target_has_a_seed_corpus() {
    // Criterion 3: valid and boundary inputs, committed in
    // `fuzz/seeds/<target>/`. `fuzz/corpus/` is the fuzzer's own, and
    // ignored: a run reads the seeds as a second corpus directory
    // (`cargo fuzz run <target> fuzz/corpus/<target> fuzz/seeds/<target>`).
    let corpus = workspace_root().join("fuzz/seeds");
    let mut wrong = Vec::new();
    for (name, _) in fuzz_targets() {
        let seeds = std::fs::read_dir(corpus.join(&name))
            .map(|entries| entries.flatten().filter(|e| e.path().is_file()).count())
            .unwrap_or(0);
        if seeds < 2 {
            wrong.push(format!("{name}: {seeds} seeds"));
        }
    }
    assert!(wrong.is_empty(), "fewer than two seeds: {wrong:?}");
}

#[test]
fn tru_003_testing_and_redteam_docs_list_every_target() {
    // Criterion 7: testing.md and redteam.md list the targets.
    let root = workspace_root();
    for doc in ["docs/engineering/testing.md", "docs/security/redteam.md"] {
        let text = std::fs::read_to_string(root.join(doc)).expect(doc);
        let missing: Vec<String> = fuzz_targets()
            .into_iter()
            .map(|(name, _)| name)
            .filter(|name| !text.contains(&format!("`{name}`")))
            .collect();
        assert!(missing.is_empty(), "{doc} does not list {missing:?}");
    }
}

#[test]
fn tru_003_ci_runs_check_fuzz_and_builds_every_target() {
    // Criteria 2 and 3: CI runs check-fuzz and `cargo fuzz build`, which
    // builds every target. `cargo xtask ci` runs what ci.yml runs
    // (`ci_runs_every_command_that_ci_yml_runs_with_its_jobs_timeout`).
    let ci =
        std::fs::read_to_string(workspace_root().join(".github/workflows/ci.yml")).expect("ci.yml");
    for command in ["cargo xtask check-fuzz", "fuzz build"] {
        assert!(ci.contains(command), "ci.yml does not run `{command}`");
    }
}
