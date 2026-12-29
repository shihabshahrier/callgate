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

    fn file(&self) -> String {
        std::fs::read_to_string(self.path("baseline.json")).expect("the baseline")
    }

    /// Writes what the search gives now as the file, its floor too, then
    /// changes it by `edit`.
    fn baseline(&self, edit: impl FnOnce(&mut Value)) {
        let ran = self.eval(&["--write", "--move-floor"]);
        assert_eq!(ran.code, Some(0), "{}\n{}", ran.stdout, ran.stderr);
        let written = self.file();
        let mut file: Value = serde_json::from_str(&written).expect("JSON");
        // The layout is the command's own, so an edit changes no other byte.
        assert_eq!(laid_out(&file), written);
        edit(&mut file);
        self.write("baseline.json", &laid_out(&file));
    }

    /// `--check`, which must fail and say each of `parts` on stderr.
    fn refused(&self, what: &str, parts: &[&str]) {
        let ran = self.eval(&["--check"]);
        assert_eq!(ran.code, Some(1), "{what}: {}", ran.stdout);
        for part in parts {
            assert!(
                ran.stderr.contains(part),
                "{what}: no {part:?} in:\n{}",
                ran.stderr
            );
        }
    }
}

/// `file` as the command writes it.
fn laid_out(file: &Value) -> String {
    format!("{file:#}\n")
}

/// The command that a failed check names.
const REWRITE: &str = "cargo xtask search-eval --write";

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
            "left_out": {
                "too_long": {"count": 0, "tasks": []},
                "unknown_tool": {"count": 1,
                                 "tasks": [{"task": "q5", "tools": ["gone_tool"]}]},
            },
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

/// `search_tools` takes a query of 500 characters and refuses a longer one,
/// so such a task is left out, with its length. Characters count, not bytes.
#[test]
fn dis_005_a_query_longer_than_search_tools_takes_is_left_out() {
    let mut tasks = small_tasks();
    let taken = format!("archive {}", "é".repeat(492));
    tasks.push(task("q8", "Office", &taken, &["anna"]));
    tasks.push(task("q9", "Office", &format!("{taken}é"), &["anna"]));
    // Longer, and it names a tool outside the corpus: listed once.
    tasks.push(task("q10", "Office", &format!("{taken}é"), &["gone_tool"]));
    let data = Data::new(&small_tools(), &json!(tasks));
    let set = data.report(&[])["livemcpbench"].clone();
    assert_eq!(set["queries"], 7, "{set:#}");
    assert_eq!(
        set["left_out"],
        json!({
            "too_long": {"count": 1, "tasks": [{"task": "q9", "characters": 501}]},
            "unknown_tool": {"count": 2, "tasks": [
                {"task": "q5", "tools": ["gone_tool"]},
                {"task": "q10", "tools": ["gone_tool"]}]},
        }),
        "{set:#}"
    );
    let text = data.eval(&[]).stdout;
    assert!(text.contains("q9: 501 characters"), "{text}");
}

/// Criteria 4 and 6, as ruled in 8174673423: the committed file is what the
/// commit gives, exactly. Any other value fails, is named, and so is the
/// command that rewrites the file; equal numbers with other rankings too.
#[test]
fn dis_005_the_file_is_what_the_commit_gives_exactly() {
    let data = small();
    data.baseline(|_| {});
    let ran = data.eval(&["--check"]);
    assert_eq!(ran.code, Some(0), "{}\n{}", ran.stdout, ran.stderr);
    assert!(
        ran.stdout.contains("same as the baseline"),
        "{}",
        ran.stdout
    );
    // With `--json`, stdout is one JSON document and nothing else.
    let ran = data.eval(&["--check", "--json"]);
    assert_eq!(ran.code, Some(0), "{}", ran.stderr);
    let said: Value = serde_json::from_str(&ran.stdout).expect("one JSON document");
    assert_eq!(said, data.report(&[]));
    assert!(
        ran.stderr.contains("same as the baseline"),
        "{}",
        ran.stderr
    );

    type Edit = fn(&mut Value);
    let edits: [(&str, Edit); 9] = [
        ("recall_at_5", |s| s["recall_at_5"] = json!(74.9999)),
        ("recall_at_10", |s| s["recall_at_10"] = json!(99.9999)),
        ("rankings", |s| s["rankings"] = json!("0".repeat(64))),
        ("queries", |s| s["queries"] = json!(7)),
        ("tasks", |s| s["tasks"] = json!(8)),
        ("tools", |s| s["tools"] = json!(12)),
        ("left_out.unknown_tool", |s| {
            s["left_out"]["unknown_tool"]["count"] = json!(2);
        }),
        ("Office.recall_at_5", |s| {
            s["subsets"]["Office"]["recall_at_5"] = json!(62.5001);
        }),
        ("Office", |s| {
            s["subsets"]
                .as_object_mut()
                .expect("subsets")
                .remove("Office");
        }),
    ];
    for (what, edit) in edits {
        data.baseline(|file| edit(&mut file["report"]["livemcpbench"]));
        data.refused(what, &[what, REWRITE]);
    }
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

/// Fifty queries in one category and ten in another. Of the three tools each
/// needs, one is among the first 5 results and two are among the first 10.
fn with_a_floor() -> Data {
    let tasks: Vec<Value> = (0..60)
        .map(|n| {
            let category = if n < 50 { "Big" } else { "Small" };
            task(
                &format!("q{n}"),
                category,
                "archive",
                &["anna", "gina", "fetch"],
            )
        })
        .collect();
    Data::new(&small_tools(), &json!(tasks))
}

/// Criterion 4, as ruled in 8174673423: a number more than 2 points under its
/// floor fails, in the whole and in every subset of 50 queries or more; 2
/// points exactly do not. The floor holds those subsets and no other.
#[test]
fn dis_005_a_fall_of_more_than_two_points_from_the_floor_fails() {
    let data = with_a_floor();
    let set = data.report(&[])["livemcpbench"].clone();
    assert_eq!(set["subsets"]["Big"]["compared"], true, "{set:#}");
    assert_eq!(set["subsets"]["Small"]["compared"], false, "{set:#}");
    assert_eq!(
        (&set["recall_at_5"], &set["recall_at_10"]),
        (&json!(33.3333), &json!(66.6667))
    );

    type Edit = fn(&mut Value);
    let cases: [(&str, Edit, Option<&str>); 9] = [
        ("whole", |f| f["recall_at_5"] = json!(35.3333), None),
        (
            "whole, past it",
            |f| f["recall_at_5"] = json!(35.3334),
            Some("recall_at_5 fell"),
        ),
        (
            "whole at 10",
            |f| f["recall_at_10"] = json!(68.6668),
            Some("recall_at_10 fell"),
        ),
        ("a rise", |f| f["recall_at_5"] = json!(0.0), None),
        (
            "the large subset",
            |f| f["subsets"]["Big"]["recall_at_10"] = json!(68.6668),
            Some("Big: recall_at_10 fell"),
        ),
        (
            "the large subset, at the limit",
            |f| f["subsets"]["Big"]["recall_at_5"] = json!(35.3333),
            None,
        ),
        (
            "no floor for the large subset",
            |f| f["subsets"] = json!({}),
            Some("Big"),
        ),
        (
            "a floor for the small subset",
            |f| f["subsets"]["Small"] = json!({"recall_at_10": 0.0, "recall_at_5": 0.0}),
            Some("Small"),
        ),
        (
            "a floor for no subset",
            |f| f["subsets"]["Gone"] = json!({"recall_at_10": 0.0, "recall_at_5": 0.0}),
            Some("Gone"),
        ),
    ];
    for (what, edit, fell) in cases {
        data.baseline(|file| edit(&mut file["floor"]["livemcpbench"]));
        if let Some(fell) = fell {
            data.refused(what, &[fell, "--move-floor"]);
        } else {
            let ran = data.eval(&["--check"]);
            assert_eq!(ran.code, Some(0), "{what}: {}", ran.stderr);
        }
    }
}

/// The plain rewrite keeps the floor, whatever the numbers did, and still
/// fails past it; only `--move-floor` moves it.
#[test]
fn dis_005_the_floor_moves_only_on_purpose() {
    let data = small();
    // A number that rose, and rankings that changed.
    data.baseline(|file| {
        file["report"]["livemcpbench"]["recall_at_5"] = json!(74.0);
        file["report"]["livemcpbench"]["rankings"] = json!("0".repeat(64));
        file["floor"]["livemcpbench"]["recall_at_5"] = json!(74.0);
    });
    let ran = data.eval(&["--write"]);
    assert_eq!(ran.code, Some(0), "{}\n{}", ran.stdout, ran.stderr);
    let file: Value = serde_json::from_str(&data.file()).expect("JSON");
    assert_eq!(file["report"], data.report(&[]));
    assert_eq!(file["floor"]["livemcpbench"]["recall_at_5"], 74.0);
    assert_eq!(data.eval(&["--check"]).code, Some(0));

    let ran = data.eval(&["--write", "--move-floor"]);
    assert_eq!(ran.code, Some(0), "{}", ran.stderr);
    let file: Value = serde_json::from_str(&data.file()).expect("JSON");
    assert_eq!(
        file["floor"],
        json!({"livemcpbench": {"recall_at_5": 75.0, "recall_at_10": 100.0, "subsets": {}}})
    );

    data.baseline(|file| file["floor"]["livemcpbench"]["recall_at_5"] = json!(77.0001));
    let ran = data.eval(&["--write"]);
    assert_eq!(ran.code, Some(1), "{}", ran.stdout);
    assert!(ran.stderr.contains("recall_at_5 fell"), "{}", ran.stderr);
    assert!(data.file().contains("77.0001"), "{}", data.file());

    // Without a file there is no floor to keep.
    std::fs::remove_file(data.path("baseline.json")).expect("remove");
    let ran = data.eval(&["--write"]);
    assert_eq!(ran.code, Some(1), "{}", ran.stdout);
    assert!(ran.stderr.contains("--move-floor"), "{}", ran.stderr);
    assert!(!data.path("baseline.json").exists());

    // A floor moves with the file only, and a broken ranking is never written.
    for args in [
        &["--move-floor"][..],
        &["--check", "--move-floor"],
        &["--check", "--write"],
        &["--write", "--broken", "reversed"],
    ] {
        assert_eq!(data.eval(args).code, Some(2), "{args:?}");
    }
    assert!(!data.path("baseline.json").exists());
}

/// Criterion 4: other data is "not comparable". It fails, says nothing of a
/// fall, and the plain rewrite does not take it: the floor is of other data.
#[test]
fn dis_005_other_data_is_not_comparable() {
    let data = small();
    data.baseline(|file| file["floor"]["livemcpbench"]["recall_at_5"] = json!(99.0));
    let before = data.file();
    // The same tasks, and other bytes.
    data.write(TASKS, &format!("{}\n", json!(small_tasks())));
    data.refused("other bytes", &["not comparable", TASKS]);
    assert!(!data.eval(&["--check"]).stderr.contains("fell"));
    let ran = data.eval(&["--write"]);
    assert_eq!(ran.code, Some(1), "{}", ran.stdout);
    assert!(ran.stderr.contains("not comparable"), "{}", ran.stderr);
    assert_eq!(data.file(), before);
}

/// The file is read strictly: every key once and no other, each number a
/// recall, and the bytes as the command writes them.
#[test]
fn dis_005_the_file_is_read_strictly() {
    let data = small();
    data.baseline(|_| {});
    let good = data.file();
    let floor = good.find("\"recall_at_5\": 75.0").expect("the floor");
    let report = good.rfind("\"recall_at_5\": 75.0").expect("the report");
    assert!(floor < report, "{good}");
    let at = |at: usize, new: &str| {
        let end = at + "\"recall_at_5\": 75.0".len();
        format!("{}{new}{}", &good[..at], &good[end..])
    };
    let twice = "\"recall_at_5\": 75.0,\n      \"recall_at_5\": 0.0";
    for (what, text) in [
        ("empty", String::new()),
        ("no keys", "{}".to_owned()),
        ("a key twice in the floor", at(floor, twice)),
        ("a key twice in the report", at(report, twice)),
        (
            "a subset twice",
            good.replacen("\"subsets\": {}", "\"subsets\": {\"A\": {\"recall_at_10\": 1.0, \"recall_at_5\": 1.0}, \"A\": {\"recall_at_10\": 1.0, \"recall_at_5\": 1.0}}", 1),
        ),
        (
            "an unknown key",
            at(floor, "\"recall_at_5\": 75.0,\n      \"note\": 1"),
        ),
        ("a missing key", at(floor, "\"recall_at_7\": 75.0")),
        ("no number", at(floor, "\"recall_at_5\": null")),
        ("not finite", at(floor, "\"recall_at_5\": 1e999")),
        ("under 0", at(floor, "\"recall_at_5\": -0.0001")),
        ("over 100", at(floor, "\"recall_at_5\": 100.0001")),
        ("other spaces", good.replacen("  ", "   ", 1)),
        ("more after it", format!("{good}{{}}")),
    ] {
        assert_ne!(text, good, "{what}");
        data.write("baseline.json", &text);
        data.refused(what, &["baseline.json"]);
    }
}

/// Most bytes of one file.
const BOUND: usize = 4 << 20;

/// `value` as JSON, with spaces after it up to `bytes`.
fn padded(value: &Value, bytes: usize) -> String {
    let text = value.to_string();
    let spaces = " ".repeat(bytes - text.len());
    text + &spaces
}

/// Criterion 5: the check never passes without having looked, and the files
/// are data: what has not the expected shape fails with the file named.
#[test]
fn dis_005_what_cannot_be_read_fails_with_its_file() {
    let data = small();
    let ran = data.eval(&["--check"]);
    assert_eq!(ran.code, Some(1), "no baseline: {}", ran.stdout);
    assert!(ran.stderr.contains("baseline.json"), "{}", ran.stderr);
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
            "a label numbered by a word",
            TASKS,
            one(&|t| t[0]["Annotator Metadata"]["Tools"] = json!("one. gina")),
        ),
        (
            "a label with no name",
            TASKS,
            one(&|t| t[0]["Annotator Metadata"]["Tools"] = json!("1. gina\n2.")),
        ),
        (
            "every task left out",
            TASKS,
            json!([task("q1", "Office", "archive", &["gone_tool"])]).to_string(),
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
            padded(&small_tools(), BOUND + 1),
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

    let data = small();
    data.write(TOOLS, &padded(&small_tools(), BOUND));
    assert_eq!(data.eval(&[]).code, Some(0), "a file of the bound's size");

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

/// The vendored corpus: its counts, the tasks left out, and that the
/// committed file is what this commit gives, on whatever machine runs this.
#[test]
fn dis_005_the_shipped_search_holds_the_committed_baseline() {
    let ran = eval(&["--json"]);
    assert_eq!(ran.code, Some(0), "{}", ran.stderr);
    let said: Value = serde_json::from_str(&ran.stdout).expect("JSON");
    let set = &said["livemcpbench"];
    assert_eq!(
        (&set["tools"], &set["tasks"], &set["queries"]),
        (&json!(525), &json!(95), &json!(88))
    );
    assert_eq!(
        set["left_out"]["too_long"],
        json!({"count": 2, "tasks": [
            {"task": "3a5cfe49-72e3-48ec-885a-39d62f8f1904", "characters": 18686},
            {"task": "b84fbf2e-2e19-4cc4-ab86-8a32bd0d33ed", "characters": 631}]})
    );
    assert_eq!(set["left_out"]["unknown_tool"]["count"], 5);
    let mut missing: Vec<&str> = set["left_out"]["unknown_tool"]["tasks"]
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
