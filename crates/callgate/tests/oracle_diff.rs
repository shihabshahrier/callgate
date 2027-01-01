//! The oracle differential harness (#156; docs/reference/oracle-diff.md).
//!
//! BikroyBuddy's scenario oracle predicts the decisions callgate's gate
//! makes. This harness decides the same cases with callgate's own config
//! loader (`config::load`) and gate (`Gate::check`), and writes what they
//! decided, so BikroyBuddy's test can compare its oracle against it.
//!
//! `oracle_differential` does nothing unless `ORACLE_CASES` (the input file)
//! and `ORACLE_OUT` (where to write the results) are set;
//! `cargo xtask oracle-diff <cases.json> <out.json>` sets them. The input
//! format is a contract with BikroyBuddy's `internal/scenario/oracle` test
//! data: [`decide`] refuses anything else, naming what is wrong.

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use callgate::config;
use callgate_gate::{Call, Gate, InForce, MemoryDecisionLog, RunState};
use callgate_policy::Caller;
use callgate_testkit::gate::FixedState as _;
use serde_json::{Map, Value, json};

/// The keys of a case, and of a call.
const CASE_KEYS: &[&str] = &["name", "files", "main", "calls"];
const CALL_KEYS: &[&str] = &["name", "tool", "args_json", "caller", "run_calls"];

/// The main config file of a case that names none.
const DEFAULT_MAIN: &str = "main.toml";

/// Decides every case in `cases`, writing each case's files under its own
/// directory of `scratch`. The result has one entry per case, in order:
/// `{"name", "load", "calls"}`, `load` being `ok` or `error: ` and the
/// load's diagnostics joined with ` | `, and each call
/// `{"name", "verdict", "code", "rules", "rule", "reason"}` from its
/// decision record (`""` for no code, rule or reason).
async fn decide(cases: &Value, scratch: &Path) -> Result<Value, String> {
    let cases = cases.as_array().ok_or("the cases are not a JSON array")?;
    let mut results = Vec::with_capacity(cases.len());
    let mut names = std::collections::HashSet::new();
    for (index, case) in cases.iter().enumerate() {
        let at = |what: &str| format!("case {index}: {what}");
        let case = object(case, CASE_KEYS).map_err(|why| at(&why))?;
        let name = string(case, "name").ok_or_else(|| at("`name` must be a string"))?;
        if !names.insert(name) {
            return Err(at(&format!("another case is named {name:?}")));
        }
        let at = |what: &str| format!("case {index} ({name:?}): {what}");
        let files = case
            .get("files")
            .and_then(Value::as_object)
            .ok_or_else(|| at("`files` must be an object of file names and texts"))?;
        let main = match case.get("main") {
            None => DEFAULT_MAIN,
            Some(main) => main.as_str().ok_or_else(|| at("`main` must be a string"))?,
        };
        let calls = match case.get("calls") {
            None => &[][..],
            Some(calls) => calls
                .as_array()
                .map(Vec::as_slice)
                .ok_or_else(|| at("`calls` must be an array"))?,
        };
        let calls = calls
            .iter()
            .enumerate()
            .map(|(n, call)| CaseCall::parse(call).map_err(|why| at(&format!("call {n}: {why}"))))
            .collect::<Result<Vec<_>, _>>()?;
        let mut call_names = std::collections::HashSet::new();
        if let Some((n, call)) = calls
            .iter()
            .enumerate()
            .find(|(_, call)| !call_names.insert(call.name.as_str()))
        {
            return Err(at(&format!(
                "call {n}: another call of the case is named {:?}",
                call.name
            )));
        }

        let dir = scratch.join(index.to_string());
        for (file, text) in files {
            let path = inside(&dir, file).map_err(|why| at(&why))?;
            let text = text
                .as_str()
                .ok_or_else(|| at(&format!("the text of `{file}` must be a string")))?;
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| at(&format!("{file}: {e}")))?;
            }
            std::fs::write(&path, text).map_err(|e| at(&format!("{file}: {e}")))?;
        }
        let main = inside(&dir, main).map_err(|why| at(&why))?;
        let bytes = std::fs::read(&main)
            .map_err(|e| at(&format!("the main file is not among `files`: {e}")))?;

        // An `include` may name only the case's own files: one that leaves
        // the case's directory (`..`, an absolute path) is not read (#160
        // review).
        let mut confined = |path: &Path| -> std::io::Result<Vec<u8>> {
            let plain = path.strip_prefix(&dir).is_ok_and(|rest| {
                rest.components()
                    .all(|part| matches!(part, Component::Normal(_)))
            });
            if !plain {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "an included file must be one of the case's `files`",
                ));
            }
            config::read_config(path)
        };
        let mut decided = Vec::with_capacity(calls.len());
        let load = match config::load_with(&main, &bytes, &mut confined) {
            Err(diagnostics) => {
                let messages: Vec<String> = diagnostics
                    .iter()
                    .map(|d| case_relative(&d.message, &dir))
                    .collect();
                format!("error: {}", messages.join(" | "))
            }
            Ok(loaded) => {
                let log = Arc::new(MemoryDecisionLog::new());
                let in_force = InForce::of(loaded.policy);
                let gate = Gate::new(log.clone());
                for call in &calls {
                    let run = RunState::new("run").calls(call.run_calls);
                    // Labels as `serve` resolves them, with no annotations:
                    // no server lists a tool here (GAT-003).
                    let server = call.tool.split_once('.').map_or("", |(server, _)| server);
                    let labels = loaded
                        .labels
                        .resolve(&call.tool, loaded.trusted_servers.contains(server), None)
                        .uses(&call.args, call.caller);
                    let request = Call::new(&call.tool, call.args.clone())
                        .caller(call.caller)
                        .labels(labels);
                    let _ = gate.check_fixed(&in_force, &request, &run).await;
                    let record = log.records().pop().ok_or_else(|| {
                        at(&format!("{}: the gate recorded no decision", call.name))
                    })?;
                    decided.push(json!({
                        "name": call.name,
                        "verdict": record.verdict.as_str(),
                        "code": record.code.unwrap_or_default(),
                        "rules": record.rules,
                        "rule": record.rule.unwrap_or_default(),
                        "reason": record.reason.unwrap_or_default(),
                    }));
                }
                "ok".to_owned()
            }
        };
        results.push(json!({"name": name, "load": load, "calls": decided}));
    }
    Ok(Value::Array(results))
}

/// One call of a case.
struct CaseCall {
    name: String,
    tool: String,
    args: Value,
    caller: Caller,
    run_calls: u64,
}

impl CaseCall {
    fn parse(call: &Value) -> Result<CaseCall, String> {
        let call = object(call, CALL_KEYS)?;
        let name = string(call, "name").ok_or("`name` must be a string")?;
        let tool = string(call, "tool").ok_or("`tool` must be a string")?;
        if !is_tool_name(tool) {
            return Err(format!(
                "`tool` must be `server.tool` (letters, digits, `_` and `-`, and `.` in the tool \
                 part), not {tool:?}"
            ));
        }
        let args = match call.get("args_json") {
            None => Value::Object(Map::new()),
            Some(text) => {
                let text = text.as_str().ok_or("`args_json` must be a string")?;
                let args: Value = serde_json::from_str(text)
                    .map_err(|e| format!("`args_json` is not JSON: {e}"))?;
                if !args.is_object() {
                    return Err("`args_json` must hold a JSON object".to_owned());
                }
                args
            }
        };
        let caller = match call.get("caller").map(Value::as_str) {
            None | Some(Some("direct")) => Caller::Direct,
            Some(Some("code")) => Caller::Code,
            Some(Some("adapter")) => Caller::Adapter,
            Some(_) => return Err("`caller` must be `direct`, `code` or `adapter`".to_owned()),
        };
        let run_calls = match call.get("run_calls") {
            None => 0,
            Some(n) => n
                .as_u64()
                .ok_or("`run_calls` must be a non-negative integer")?,
        };
        Ok(CaseCall {
            name: name.to_owned(),
            tool: tool.to_owned(),
            args,
            caller,
            run_calls,
        })
    }
}

/// `message` with the case's directory left out of every path in it, so
/// the output names files as the case does and does not depend on where
/// the scratch directory is (#164): `<dir>/../x.toml` reads `../x.toml`.
fn case_relative(message: &str, dir: &Path) -> String {
    let dir = dir.display().to_string();
    message.replace(&format!("{dir}/"), "").replace(&dir, ".")
}

/// Whether `name` has the `server.tool` form of a tool callgate would list:
/// a server name of letters, digits, `_` and `-`, a `.`, and a tool name of
/// those and `.`.
fn is_tool_name(name: &str) -> bool {
    let Some((server, tool)) = name.split_once('.') else {
        return false;
    };
    let allowed = |part: &str, dot: bool| {
        !part.is_empty()
            && part
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-') || (dot && c == '.'))
    };
    allowed(server, false) && allowed(tool, true)
}

/// `value` as an object with no keys but `known`.
fn object<'v>(value: &'v Value, known: &[&str]) -> Result<&'v Map<String, Value>, String> {
    let map = value.as_object().ok_or("not a JSON object")?;
    match map.keys().find(|key| !known.contains(&key.as_str())) {
        Some(key) => Err(format!(
            "unknown key `{key}` (the keys are {})",
            known.join(", ")
        )),
        None => Ok(map),
    }
}

fn string<'v>(map: &'v Map<String, Value>, key: &str) -> Option<&'v str> {
    map.get(key).and_then(Value::as_str)
}

/// `file`, a relative path made of plain names, under `dir`; anything that
/// could leave `dir` (`..`, an absolute path) is refused.
fn inside(dir: &Path, file: &str) -> Result<PathBuf, String> {
    let path = Path::new(file);
    let plain = !file.is_empty()
        && path
            .components()
            .all(|part| matches!(part, Component::Normal(_)));
    if plain {
        Ok(dir.join(path))
    } else {
        Err(format!(
            "`{file}` is not a relative path of plain names (no `..`, no leading `/`)"
        ))
    }
}

/// A fresh, empty directory for one run of the harness.
fn scratch() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("oracle-diff-")
        .tempdir()
        .expect("a temporary directory")
}

/// The cases in `cases_path`, decided and written to `out_path`, in a
/// scratch directory of their own that is removed before this returns,
/// whatever the outcome; and that directory's path, for the tests.
async fn run(cases_path: &Path, out_path: &Path) -> (Result<(), String>, PathBuf) {
    let scratch = scratch();
    let path = scratch.path().to_path_buf();
    let result = async {
        let text =
            std::fs::read(cases_path).map_err(|e| format!("{}: {e}", cases_path.display()))?;
        let cases: Value = serde_json::from_slice(&text)
            .map_err(|e| format!("{}: not JSON: {e}", cases_path.display()))?;
        let results = decide(&cases, scratch.path()).await?;
        let mut out = serde_json::to_vec_pretty(&results).expect("JSON");
        out.push(b'\n');
        std::fs::write(out_path, out).map_err(|e| format!("{}: {e}", out_path.display()))
    }
    .await;
    drop(scratch);
    (result, path)
}

/// BikroyBuddy's run (`cargo xtask oracle-diff`): the cases in
/// `ORACLE_CASES`, decided, written to `ORACLE_OUT`. A refusal is the
/// test's panic message, on stderr when the test runs with `--nocapture`
/// (as `xtask oracle-diff` runs it).
#[tokio::test]
async fn oracle_differential() {
    let Some(cases_path) = std::env::var_os("ORACLE_CASES") else {
        return;
    };
    let out_path = std::env::var_os("ORACLE_OUT").expect("ORACLE_OUT, with ORACLE_CASES");
    let (result, _) = run(Path::new(&cases_path), Path::new(&out_path)).await;
    if let Err(why) = result {
        panic!("{why}");
    }
}

/// The committed example: its results are the committed expected ones.
#[tokio::test]
async fn gat_002_oracle_diff_decides_the_example() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/oracle-diff");
    let cases: Value =
        serde_json::from_slice(&std::fs::read(fixtures.join("cases.json")).expect("cases"))
            .expect("JSON");
    let expected: Value =
        serde_json::from_slice(&std::fs::read(fixtures.join("expected.json")).expect("expected"))
            .expect("JSON");
    let scratch = scratch();
    let results = decide(&cases, scratch.path()).await.expect("decided");
    assert_eq!(
        results,
        expected,
        "got:\n{}",
        serde_json::to_string_pretty(&results).expect("JSON")
    );
}

/// The input format is a contract: anything else is refused, and the error
/// names the case and what is wrong.
#[tokio::test]
async fn gat_002_oracle_diff_refuses_input_outside_the_format() {
    let ok_files = json!({"main.toml": "version = 1\n"});
    let cases = [
        (json!({"name": "x"}), "not a JSON array"),
        (
            json!([{"name": 1, "files": ok_files}]),
            "case 0: `name` must be a string",
        ),
        (
            json!([{"name": "x", "files": ok_files, "extra": true}]),
            "case 0: unknown key `extra`",
        ),
        (json!([{"name": "x"}]), "`files` must be an object"),
        (
            json!([{"name": "x", "files": {"../escape.toml": "version = 1\n"}}]),
            "`../escape.toml` is not a relative path",
        ),
        (
            json!([{"name": "x", "files": {"/etc/escape.toml": "version = 1\n"}}]),
            "`/etc/escape.toml` is not a relative path",
        ),
        (
            json!([{"name": "x", "files": ok_files, "main": "other.toml"}]),
            "the main file is not among `files`",
        ),
        (
            json!([{"name": "x", "files": ok_files, "calls": [{"name": "c", "tool": "a.b", "args_json": "[1]"}]}]),
            "call 0: `args_json` must hold a JSON object",
        ),
        (
            json!([{"name": "x", "files": ok_files, "calls": [{"name": "c", "tool": "a.b", "caller": "model"}]}]),
            "call 0: `caller` must be",
        ),
        (
            json!([{"name": "x", "files": ok_files, "calls": [{"name": "c", "tool": "a.b", "run_calls": -1}]}]),
            "call 0: `run_calls` must be a non-negative integer",
        ),
        (
            json!([{"name": "x", "files": ok_files, "calls": [{"name": "c", "tools": "a.b"}]}]),
            "call 0: unknown key `tools`",
        ),
        // Tester's review of #160: the rest of the format.
        (
            json!([{"name": "x", "files": {"main.toml": 1}}]),
            "the text of `main.toml` must be a string",
        ),
        (
            json!([{"name": "x", "files": ok_files, "main": 1}]),
            "`main` must be a string",
        ),
        (
            json!([{"name": "x", "files": {"./main.toml": "version = 1\n"}}]),
            "`./main.toml` is not a relative path",
        ),
        (
            json!([{"name": "x", "files": {"": "version = 1\n"}}]),
            "`` is not a relative path",
        ),
        (
            json!([{"name": "x", "files": ok_files, "calls": {"name": "c"}}]),
            "`calls` must be an array",
        ),
        (
            json!([{"name": "x", "files": ok_files, "calls": ["c"]}]),
            "call 0: not a JSON object",
        ),
        (
            json!([{"name": "x", "files": ok_files, "calls": [{"name": "c"}]}]),
            "call 0: `tool` must be a string",
        ),
        (
            json!([{"name": "x", "files": ok_files, "calls": [{"tool": "a.b"}]}]),
            "call 0: `name` must be a string",
        ),
        (
            json!([{"name": "x", "files": ok_files, "calls": [{"name": "c", "tool": "a.b", "args_json": {"k": 1}}]}]),
            "call 0: `args_json` must be a string",
        ),
        (
            json!([{"name": "x", "files": ok_files, "calls": [{"name": "c", "tool": "a.b", "args_json": "{"}]}]),
            "call 0: `args_json` is not JSON",
        ),
        (
            json!([{"name": "x", "files": ok_files, "calls": [{"name": "c", "tool": "a.b", "run_calls": 1.5}]}]),
            "call 0: `run_calls` must be a non-negative integer",
        ),
        (
            json!([{"name": "x", "files": ok_files}, {"name": "y", "files": ok_files, "calls": [{"name": "c", "tool": "a.b", "caller": 1}]}]),
            "case 1 (\"y\"): call 0: `caller` must be",
        ),
    ];
    for (input, needle) in cases {
        let scratch = scratch();
        let error = decide(&input, scratch.path()).await.expect_err(needle);
        assert!(error.contains(needle), "{needle}: {error}");
    }
}

/// A case whose config does not load gives its diagnostics, and no calls.
#[tokio::test]
async fn gat_002_oracle_diff_reports_a_config_that_does_not_load() {
    let cases = json!([{
        "name": "bad",
        "files": {"main.toml": "version = 1\n\n[[rule]]\nid = \"r\"\nverdict = \"perhaps\"\n"},
        "calls": [{"name": "c", "tool": "a.b"}],
    }]);
    let scratch = scratch();
    let results = decide(&cases, scratch.path()).await.expect("decided");
    let load = results[0]["load"].as_str().expect("load");
    assert!(
        load.starts_with("error: ") && load.contains("perhaps"),
        "{load}"
    );
    assert_eq!(results[0]["calls"], json!([]));
}

/// Tester's review of #160: each `caller` reaches the gate as itself, and
/// `run_calls` as `run.calls`; a call's defaults are `direct` and 0.
#[tokio::test]
async fn gat_002_oracle_diff_passes_the_caller_and_the_run_calls() {
    let rules = "version = 1\n\n\
                 [[rule]]\nid = \"code\"\ntools = [\"a.b\"]\nverdict = \"allow\"\nwhen = 'caller == \"code\"'\n\n\
                 [[rule]]\nid = \"adapter\"\ntools = [\"a.b\"]\nverdict = \"allow\"\nwhen = 'caller == \"adapter\"'\n\n\
                 [[rule]]\nid = \"direct\"\ntools = [\"a.b\"]\nverdict = \"allow\"\nwhen = 'caller == \"direct\" && run.calls == 0'\n\n\
                 [[rule]]\nid = \"third\"\ntools = [\"a.b\"]\nverdict = \"allow\"\nwhen = 'caller == \"direct\" && run.calls == 2'\n";
    let cases = json!([{
        "name": "callers",
        "files": {"main.toml": rules},
        "calls": [
            {"name": "default", "tool": "a.b"},
            {"name": "direct", "tool": "a.b", "caller": "direct", "run_calls": 0},
            {"name": "code", "tool": "a.b", "caller": "code"},
            {"name": "adapter", "tool": "a.b", "caller": "adapter"},
            {"name": "third", "tool": "a.b", "run_calls": 2},
            {"name": "second", "tool": "a.b", "run_calls": 1},
        ],
    }]);
    let scratch = scratch();
    let results = decide(&cases, scratch.path()).await.expect("decided");
    assert_eq!(results[0]["load"], "ok", "{results}");
    let rules: Vec<(String, Value)> = results[0]["calls"]
        .as_array()
        .expect("calls")
        .iter()
        .map(|call| {
            (
                call["name"].as_str().expect("name").to_owned(),
                call["rules"].clone(),
            )
        })
        .collect();
    assert_eq!(
        rules,
        [
            ("default".to_owned(), json!(["direct"])),
            ("direct".to_owned(), json!(["direct"])),
            ("code".to_owned(), json!(["code"])),
            ("adapter".to_owned(), json!(["adapter"])),
            ("third".to_owned(), json!(["third"])),
            ("second".to_owned(), json!([])),
        ]
    );
}

/// The architect's review of #160 (its repro): an `include` cannot read a
/// file outside the case, a sibling case's or any other.
#[tokio::test]
async fn gat_002_oracle_diff_an_include_cannot_leave_the_case() {
    let outside = tempfile::NamedTempFile::new().expect("outside");
    std::fs::write(
        outside.path(),
        "[[rule]]\nid = \"outside\"\ntools = [\"*\"]\nverdict = \"allow\"\n",
    )
    .expect("write");
    let theirs = "[[rule]]\nid = \"theirs\"\ntools = [\"*\"]\nverdict = \"allow\"\n";
    let absolute = format!(
        "version = 1\ninclude = [{:?}]\n",
        outside.path().display().to_string()
    );
    let cases = json!([
        {"name": "owner", "files": {"main.toml": "version = 1\n", "rules.toml": theirs}},
        {"name": "sibling", "files": {"main.toml": "version = 1\ninclude = [\"../0/rules.toml\"]\n"},
         "calls": [{"name": "c", "tool": "a.b"}]},
        {"name": "absolute", "files": {"main.toml": absolute},
         "calls": [{"name": "c", "tool": "a.b"}]},
        {"name": "own", "files": {"main.toml": "version = 1\ninclude = [\"rules.toml\"]\n", "rules.toml": theirs},
         "calls": [{"name": "c", "tool": "a.b"}]},
    ]);
    let scratch = scratch();
    let results = decide(&cases, scratch.path()).await.expect("decided");
    for case in [1, 2] {
        let load = results[case]["load"].as_str().expect("load");
        assert!(
            load.starts_with("error: ") && load.contains("one of the case's `files`"),
            "case {case} read a file outside its own: {}",
            results[case]
        );
    }
    // An include of the case's own file still loads.
    assert_eq!(results[3]["load"], "ok", "{}", results[3]);
    assert_eq!(results[3]["calls"][0]["verdict"], "allow", "{}", results[3]);
}

/// The scratch directory is removed after a run, and after a refused one.
#[tokio::test]
async fn gat_002_oracle_diff_removes_its_scratch_directory() {
    let dir = tempfile::tempdir().expect("dir");
    let out = dir.path().join("out.json");
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/oracle-diff");
    let (result, scratch) = run(&fixtures.join("cases.json"), &out).await;
    assert_eq!(result, Ok(()));
    assert!(out.is_file());
    assert!(!scratch.exists(), "{} is left", scratch.display());

    let bad = dir.path().join("bad.json");
    std::fs::write(&bad, r#"[{"name": "x", "files": {"main.toml": "version = 1\n"}, "calls": [{"name": "c", "tool": "nodot"}]}]"#).expect("write");
    let (result, scratch) = run(&bad, &dir.path().join("none.json")).await;
    assert!(result.is_err());
    assert!(
        !scratch.exists(),
        "{} is left after a refusal",
        scratch.display()
    );
}

/// The architect's review of #160: a call's `tool` has the `server.tool`
/// form, and names are unique, of cases and of a case's calls.
#[tokio::test]
async fn gat_002_oracle_diff_refuses_bad_tool_names_and_duplicate_names() {
    let files = json!({"main.toml": "version = 1\n"});
    let call = |tool: &str| json!({"name": "c", "tool": tool});
    let mut cases = Vec::new();
    for tool in ["nodot", "", ".x", "a.", "a b.c", "a.b c", "*.x", "a*.b"] {
        cases.push((
            json!([{"name": "x", "files": files, "calls": [call(tool)]}]),
            "`tool` must be `server.tool`".to_owned(),
        ));
    }
    cases.push((
        json!([{"name": "x", "files": files}, {"name": "x", "files": files}]),
        "case 1: another case is named \"x\"".to_owned(),
    ));
    cases.push((
        json!([{"name": "x", "files": files, "calls": [call("a.b"), call("a.c")]}]),
        "call 1: another call of the case is named \"c\"".to_owned(),
    ));
    for (input, needle) in cases {
        let scratch = scratch();
        let error = decide(&input, scratch.path()).await.expect_err(&needle);
        assert!(error.contains(&needle), "{needle}: {error}");
    }
    // Dots inside the tool part are a tool name's own.
    let scratch = scratch();
    let ok = json!([{"name": "x", "files": files, "calls": [call("github.issues.list")]}]);
    assert!(decide(&ok, scratch.path()).await.is_ok());
}

/// #164: the output does not depend on the scratch directory: load errors
/// name files relative to the case, so the same cases decided in two
/// scratch directories give the same output.
#[tokio::test]
async fn gat_002_oracle_diff_output_does_not_name_the_scratch_directory() {
    let cases = json!([
        {"name": "outside", "files": {"main.toml": "version = 1\ninclude = [\"../x.toml\"]\n"}},
        {"name": "missing", "files": {"main.toml": "version = 1\ninclude = [\"rules.toml\"]\n"}},
        {"name": "sub", "main": "conf/main.toml",
         "files": {"conf/main.toml": "version = 1\ninclude = [\"../rules.toml\"]\n",
                   "rules.toml": "[[rule]]\nid = \"r\"\nverdict = \"allow\"\n"}},
    ]);
    let (first, second) = (scratch(), scratch());
    let one = decide(&cases, first.path()).await.expect("decided");
    let two = decide(&cases, second.path()).await.expect("decided");
    assert_eq!(one, two);
    let text = one.to_string();
    for scratch in [&first, &second] {
        let shown = scratch.path().display().to_string();
        assert!(!text.contains(&shown), "{shown} is in the output: {text}");
    }
    assert!(
        one[0]["load"]
            .as_str()
            .is_some_and(|load| load.contains("../x.toml")),
        "{}",
        one[0]
    );
    // A main file in a subdirectory cannot include a file above it: the
    // path `conf/../rules.toml` stays in the case, but has a `..` part,
    // which the confined reader refuses (oracle-diff.md, `files`).
    assert!(
        one[2]["load"]
            .as_str()
            .is_some_and(|load| load.starts_with("error: ")),
        "{}",
        one[2]
    );
}
