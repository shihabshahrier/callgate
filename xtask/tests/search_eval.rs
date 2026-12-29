//! `cargo xtask search-eval` (DIS-005, #699): recall of the catalog's own
//! search on LiveMCPBench, against the committed baseline.
//!
//! The numbers are checked on a made-up corpus small enough to rank by hand.
//! Its eight `notes` tools have the same description and length, so they tie
//! and stand in the order of their names; the seventh is past rank 5 and
//! inside rank 10.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::{Value, json};

const TOOLS: &str = "tools/LiveMCPTool/tools.json";
const TASKS: &str = "annotated_data/all_annotations.json";

struct Ran {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

fn eval(args: &[&str]) -> Ran {
    let done = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .arg("search-eval")
        .args(args)
        .output()
        .expect("run xtask");
    Ran {
        code: done.status.code(),
        stdout: String::from_utf8(done.stdout).expect("stdout"),
        stderr: String::from_utf8(done.stderr).expect("stderr"),
    }
}

/// A data directory, laid out as the vendored one.
struct Data(tempfile::TempDir);

impl Data {
    fn new(tools: &Value, tasks: &Value) -> Self {
        let data = Self(tempfile::tempdir().expect("dir"));
        data.write(TOOLS, &tools.to_string());
        data.write(TASKS, &tasks.to_string());
        data
    }

    fn path(&self, file: &str) -> PathBuf {
        self.0.path().join(file)
    }

    fn write(&self, file: &str, text: &str) {
        let path = self.path(file);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("mkdir");
        std::fs::write(path, text).expect("write");
    }

    fn eval(&self, args: &[&str]) -> Ran {
        let data = self.0.path().display().to_string();
        let baseline = self.path("baseline.json").display().to_string();
        let mut all = vec!["--data", data.as_str(), "--baseline", baseline.as_str()];
        all.extend_from_slice(args);
        eval(&all)
    }

    fn report(&self, args: &[&str]) -> Value {
        let mut all = vec!["--json"];
        all.extend_from_slice(args);
        let ran = self.eval(&all);
        assert_eq!(ran.code, Some(0), "{}\n{}", ran.stdout, ran.stderr);
        serde_json::from_str(&ran.stdout).expect("JSON")
    }

    /// Writes what the search gives now as the baseline, changed by `edit`.
    fn baseline(&self, edit: impl FnOnce(&mut Value)) {
        let mut report = self.report(&[]);
        edit(&mut report["livemcpbench"]);
        self.write("baseline.json", &report.to_string());
    }
}

fn tool(name: &str, description: &str) -> Value {
    json!({"name": name, "description": description,
           "inputSchema": {"type": "object", "properties": {}}, "annotations": null})
}

fn server(name: &str, tools: &[Value]) -> Value {
    json!({"name": name, "tools": {name: {"server_name": name, "tools": tools}}})
}

fn small_tools() -> Value {
    let notes: Vec<Value> = [
        "anna", "bert", "carl", "dora", "emil", "fred", "gina", "hans",
    ]
    .iter()
    .map(|name| tool(name, "Archive."))
    .collect();
    json!([
        server("notes", &notes),
        server(
            "Mail Box",
            &[
                tool("send_letter", "Posts a letter to someone."),
                tool("fetch", "Gets a page."),
            ],
        ),
        server("web", &[tool("fetch", "Gets a page.")]),
    ])
}

fn task(id: &str, category: &str, question: &str, tools: &[&str]) -> Value {
    let listed: Vec<String> = tools
        .iter()
        .enumerate()
        .map(|(n, tool)| format!("{}. {tool}", n + 1))
        .collect();
    json!({"task_id": id, "Question": question, "answers": "", "category": category,
           "file_name": "", "Annotator Metadata": {"Tools": listed.join("\n")}})
}

fn small_tasks() -> Vec<Value> {
    vec![
        task("q1", "Office", "archive", &["gina"]),
        task("q2", "Office", "archive", &["anna", "gina"]),
        task("q3", "Travel", "post a letter", &["send_letter"]),
        task("q4", "Travel", "get page", &["fetch"]),
        task("q5", "Travel", "archive", &["anna", "gone_tool"]),
        task("q6", "Office", "archive", &["anna", "bert"]),
        task("q7", "Office", "archive", &["anna", "anna"]),
    ]
}

fn small() -> Data {
    Data::new(&small_tools(), &json!(small_tasks()))
}

/// Criteria 2 and 3: recall@k is the share of a query's labeled tools among
/// its first k results, averaged over the queries. A label with no server
/// counts for any tool of that name, one given twice is one, and a query
/// that names a tool outside the corpus is left out and named.
#[test]
fn dis_005_recall_is_the_share_of_labeled_tools_found() {
    let mut said = small().report(&[]);
    let set = &mut said["livemcpbench"];
    let files = set["files"].take();
    let hashes: Vec<&str> = [TOOLS, TASKS]
        .iter()
        .map(|file| files[file].as_str().expect("a hash"))
        .collect();
    assert!(hashes.iter().all(|hash| hash.len() == 64), "{files}");
    let rankings = set["rankings"].take();
    assert_eq!(rankings.as_str().map(str::len), Some(64), "{rankings}");
    assert_eq!(
        *set,
        json!({
            "files": null, "rankings": null,
            "tools": 11, "tasks": 7, "queries": 6,
            "left_out": [{"task": "q5", "tools": ["gone_tool"]}],
            "recall_at_5": 75.0, "recall_at_10": 100.0,
            "subsets": {
                "Office": {"queries": 4, "compared": false,
                           "recall_at_5": 62.5, "recall_at_10": 100.0},
                "Travel": {"queries": 2, "compared": false,
                           "recall_at_5": 100.0, "recall_at_10": 100.0},
            },
        }),
        "{set:#}"
    );
}

/// Criterion 3: as text too, with what was left out and what is not compared.
#[test]
fn dis_005_the_report_is_text_too() {
    let ran = small().eval(&[]);
    assert_eq!(ran.code, Some(0), "{}", ran.stderr);
    for part in [
        "livemcpbench",
        "11 tools",
        "6 of 7 tasks",
        "q5: gone_tool",
        "75.0000",
        "100.0000",
        "not compared (4 queries)",
        "not compared (2 queries)",
        TOOLS,
        TASKS,
    ] {
        assert!(ran.stdout.contains(part), "no {part:?} in:\n{}", ran.stdout);
    }
}

/// Criterion 6: the same data gives the same bytes, the hash of every
/// query's first ten results included.
#[test]
fn dis_005_two_runs_give_the_same_report() {
    let data = small();
    assert_eq!(data.eval(&["--json"]).stdout, data.eval(&["--json"]).stdout);
    assert!(!data.eval(&["--json"]).stdout.is_empty());
}

/// Criterion 4: the same numbers pass, and so does a rise.
#[test]
fn dis_005_the_same_numbers_and_a_rise_pass() {
    let data = small();
    data.baseline(|_| {});
    let ran = data.eval(&["--check"]);
    assert_eq!(ran.code, Some(0), "{}\n{}", ran.stdout, ran.stderr);
    assert!(
        ran.stdout.contains("same as the baseline"),
        "{}",
        ran.stdout
    );

    data.baseline(|set| set["recall_at_5"] = json!(10.0));
    let ran = data.eval(&["--check"]);
    assert_eq!(ran.code, Some(0), "{}\n{}", ran.stdout, ran.stderr);
    assert!(ran.stdout.contains("rose"), "{}", ran.stdout);
}

/// Criterion 7: a ranking in the reverse order, or one that does not read
/// descriptions, falls by more than 2 points and fails the comparison.
#[test]
fn dis_005_a_broken_ranking_fails_the_comparison() {
    let data = small();
    data.baseline(|_| {});
    for (broken, at_5, at_10) in [
        ("reversed", 58.3333, 100.0),
        ("no-descriptions", 16.6667, 16.6667),
    ] {
        let set = data.report(&["--broken", broken])["livemcpbench"].clone();
        assert_eq!(
            (&set["recall_at_5"], &set["recall_at_10"]),
            (&json!(at_5), &json!(at_10)),
            "{broken}"
        );
        let ran = data.eval(&["--check", "--broken", broken]);
        assert_eq!(ran.code, Some(1), "{broken}: {}", ran.stdout);
        assert!(ran.stderr.contains("recall_at_5 fell"), "{}", ran.stderr);
    }
}

/// Fifty queries in one category and ten in another, all found.
fn with_a_floor() -> Data {
    let tasks: Vec<Value> = (0..60)
        .map(|n| {
            let category = if n < 50 { "Big" } else { "Small" };
            task(&format!("q{n}"), category, "archive", &["anna"])
        })
        .collect();
    Data::new(&small_tools(), &json!(tasks))
}

/// Criterion 4 as amended: a fall of more than 2 points fails, in the whole
/// and in every subset of 50 queries or more; 2 points exactly do not, and a
/// smaller subset is reported and not compared.
#[test]
fn dis_005_a_fall_of_more_than_two_points_fails_where_fifty_queries_are() {
    let data = with_a_floor();
    let set = data.report(&[])["livemcpbench"].clone();
    assert_eq!(set["subsets"]["Big"]["compared"], true, "{set:#}");
    assert_eq!(set["subsets"]["Small"]["compared"], false, "{set:#}");

    type Edit = fn(&mut Value);
    let cases: [(&str, Edit, Option<&str>); 6] = [
        ("whole", |s| s["recall_at_5"] = json!(102.0), None),
        (
            "whole, past it",
            |s| s["recall_at_5"] = json!(102.0001),
            Some("recall_at_5 fell"),
        ),
        (
            "whole at 10",
            |s| s["recall_at_10"] = json!(102.0001),
            Some("recall_at_10 fell"),
        ),
        (
            "the large subset",
            |s| s["subsets"]["Big"]["recall_at_10"] = json!(102.0001),
            Some("Big: recall_at_10 fell"),
        ),
        (
            "the large subset, at the limit",
            |s| s["subsets"]["Big"]["recall_at_5"] = json!(102.0),
            None,
        ),
        (
            "the small subset",
            |s| s["subsets"]["Small"]["recall_at_5"] = json!(150.0),
            None,
        ),
    ];
    for (what, edit, fell) in cases {
        data.baseline(edit);
        let ran = data.eval(&["--check"]);
        assert_eq!(
            ran.code,
            Some(i32::from(fell.is_some())),
            "{what}: {}\n{}",
            ran.stdout,
            ran.stderr
        );
        if let Some(fell) = fell {
            assert!(ran.stderr.contains(fell), "{what}: {}", ran.stderr);
        }
    }
}

/// Criterion 4: another file hash, or another count over the same files, is
/// "not comparable". It fails, and says nothing of a fall.
#[test]
fn dis_005_other_data_is_not_comparable() {
    let data = small();
    data.baseline(|_| {});
    // The same tasks, and other bytes.
    data.write(TASKS, &format!("{}\n", json!(small_tasks())));
    let ran = data.eval(&["--check"]);
    assert_eq!(ran.code, Some(1), "{}", ran.stdout);
    assert!(ran.stderr.contains("not comparable"), "{}", ran.stderr);
    assert!(ran.stderr.contains(TASKS), "{}", ran.stderr);
    assert!(!ran.stderr.contains("fell"), "{}", ran.stderr);

    type Edit = fn(&mut Value);
    let edits: [(&str, Edit); 6] = [
        ("queries", |s| s["queries"] = json!(7)),
        ("tools", |s| s["tools"] = json!(12)),
        ("left_out", |s| s["left_out"] = json!([])),
        ("Office", |s| s["subsets"]["Office"]["queries"] = json!(3)),
        ("subsets", |s| {
            s["subsets"]
                .as_object_mut()
                .expect("subsets")
                .remove("Office");
        }),
        ("recall_at_5", |s| s["recall_at_5"] = Value::Null),
    ];
    for (what, edit) in edits {
        data.baseline(edit);
        let ran = data.eval(&["--check"]);
        assert_eq!(ran.code, Some(1), "{what}: {}", ran.stdout);
        assert!(ran.stderr.contains("not comparable"), "{}", ran.stderr);
        assert!(ran.stderr.contains(what), "{what}: {}", ran.stderr);
    }
}

/// Criterion 5: the check never passes without having looked, and the files
/// are data: what has not the expected shape fails with the file named.
#[test]
fn dis_005_what_cannot_be_read_fails_with_its_file() {
    let data = small();
    let ran = data.eval(&["--check"]);
    assert_eq!(ran.code, Some(1), "no baseline: {}", ran.stdout);
    assert!(ran.stderr.contains("baseline.json"), "{}", ran.stderr);
    data.write("baseline.json", "{}");
    let ran = data.eval(&["--check"]);
    assert_eq!(ran.code, Some(1), "an empty baseline: {}", ran.stdout);

    let one = |edit: &dyn Fn(&mut Value)| {
        let mut tasks = json!(small_tasks());
        edit(&mut tasks);
        tasks.to_string()
    };
    let tools = |edit: &dyn Fn(&mut Value)| {
        let mut tools = small_tools();
        edit(&mut tools);
        tools.to_string()
    };
    let cases = [
        ("no JSON", TASKS, "[".to_owned()),
        ("no tasks", TASKS, "[]".to_owned()),
        ("no tools", TOOLS, "[]".to_owned()),
        (
            "a task without labels",
            TASKS,
            one(&|t| t[0]["Annotator Metadata"]["Tools"] = json!("")),
        ),
        (
            "a label with no number",
            TASKS,
            one(&|t| t[0]["Annotator Metadata"]["Tools"] = json!("gina")),
        ),
        (
            "a task without a question",
            TASKS,
            one(&|t| t[0]["Question"] = json!(" ")),
        ),
        (
            "two tasks of one id",
            TASKS,
            one(&|t| t[1]["task_id"] = json!("q1")),
        ),
        (
            "a tool without a name",
            TOOLS,
            tools(&|t| t[0]["tools"]["notes"]["tools"][0]["name"] = json!("")),
        ),
        (
            "a description that is no text",
            TOOLS,
            tools(&|t| t[0]["tools"]["notes"]["tools"][0]["description"] = json!(7)),
        ),
        (
            "a tool without a schema",
            TOOLS,
            tools(&|t| t[0]["tools"]["notes"]["tools"][0]["inputSchema"] = Value::Null),
        ),
        (
            "a tool twice on one server",
            TOOLS,
            tools(&|t| t[0]["tools"]["notes"]["tools"][0]["name"] = json!("bert")),
        ),
        (
            "a file over the bound",
            TOOLS,
            format!("{}{}", small_tools(), " ".repeat(8 << 20)),
        ),
    ];
    for (what, file, text) in cases {
        let data = small();
        data.baseline(|_| {});
        data.write(file, &text);
        for args in [&["--check"][..], &[][..]] {
            let ran = data.eval(args);
            assert_eq!(ran.code, Some(1), "{what}: {}", ran.stdout);
            assert!(ran.stderr.contains(file), "{what}: {}", ran.stderr);
        }
    }

    // A server goes by the name the catalog gets, with `-` for the space.
    let data = small();
    data.write(
        TOOLS,
        &tools(&|t| t[1]["tools"]["Mail Box"]["tools"][0]["name"] = json!("fetch")),
    );
    let ran = data.eval(&[]);
    assert_eq!(ran.code, Some(1), "{}", ran.stdout);
    assert!(
        ran.stderr.contains("Mail-Box.fetch is listed twice"),
        "{}",
        ran.stderr
    );

    let data = small();
    std::fs::remove_file(data.path(TOOLS)).expect("remove");
    let ran = data.eval(&[]);
    assert_eq!(ran.code, Some(1), "a missing file: {}", ran.stdout);
    assert!(ran.stderr.contains(TOOLS), "{}", ran.stderr);
}

/// The vendored corpus: its counts, the five tasks left out, and that the
/// committed baseline is of these files and holds.
#[test]
fn dis_005_the_shipped_search_holds_the_committed_baseline() {
    let ran = eval(&["--json"]);
    assert_eq!(ran.code, Some(0), "{}", ran.stderr);
    let said: Value = serde_json::from_str(&ran.stdout).expect("JSON");
    let set = &said["livemcpbench"];
    assert_eq!(
        (&set["tools"], &set["tasks"], &set["queries"]),
        (&json!(525), &json!(95), &json!(90))
    );
    let mut missing: Vec<&str> = set["left_out"]
        .as_array()
        .expect("left_out")
        .iter()
        .flat_map(|task| task["tools"].as_array().expect("tools"))
        .filter_map(Value::as_str)
        .collect();
    missing.sort_unstable();
    assert_eq!(
        missing,
        [
            "ddg-search",
            "execute_command",
            "get_maven_latest_version",
            "open_document",
            "trial_references"
        ]
    );

    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    assert!(root.join("bench/search/baseline.json").is_file());
    let ran = eval(&["--check"]);
    assert_eq!(ran.code, Some(0), "{}\n{}", ran.stdout, ran.stderr);
    // Criterion 7 on the real corpus.
    for broken in ["reversed", "no-descriptions"] {
        let ran = eval(&["--check", "--broken", broken]);
        assert_eq!(ran.code, Some(1), "{broken}: {}", ran.stdout);
        assert!(ran.stderr.contains("fell"), "{broken}: {}", ran.stderr);
    }
}
