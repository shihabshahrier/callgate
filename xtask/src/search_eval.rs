//! `cargo xtask search-eval` (DIS-005, #699): how much of what a query needs
//! the catalog's own search finds, on LiveMCPBench's tools and tasks, and
//! whether that fell from the committed baseline.
//!
//! The ranking is [`Catalog::search`], what `search_tools` calls; there is no
//! other here. Recall@k is the share of a query's labeled tools among its
//! first k results, averaged over the queries. The queries are whole tasks,
//! not what a model types: the numbers compare two commits, and say little
//! about how well a model finds a tool.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use callgate_catalog::lock::file_hash;
use callgate_catalog::{Catalog, MAX_RESULTS};
use serde_json::{Map, Value, json};

/// The data set's name in the report.
const SET: &str = "livemcpbench";
const TOOLS: &str = "tools/LiveMCPTool/tools.json";
const TASKS: &str = "annotated_data/all_annotations.json";
/// Most bytes of one data file, or of the baseline.
const MAX_FILE_BYTES: u64 = 4 << 20;
/// A subset of fewer queries is reported and not compared: one query can
/// move it by more than [`MAX_FALL`] (the ruling on #699).
const FLOOR: usize = 50;
/// The largest fall that passes, in ten-thousandths of a point.
const MAX_FALL: i64 = 2 * 10_000;
const RECALLS: [&str; 2] = ["recall_at_5", "recall_at_10"];

/// A ranking broken on purpose, to show that the comparison can fail.
#[derive(Clone, Copy, PartialEq)]
enum Broken {
    Reversed,
    NoDescriptions,
}

struct Query {
    id: String,
    subset: String,
    text: String,
    /// The names of the tools it needs: the data names no server.
    labels: BTreeSet<String>,
}

struct Data {
    /// Each file read, with the SHA-256 of the bytes that were read.
    files: BTreeMap<&'static str, String>,
    catalog: Catalog,
    /// `server.tool` of each tool, to its name.
    names: BTreeMap<String, String>,
    queries: Vec<Query>,
}

/// `search-eval [--json] [--check] [--data <dir>] [--baseline <file>]
/// [--broken <how>]`; `None` for other arguments.
pub fn run(root: &Path, args: &[&str]) -> Option<ExitCode> {
    let mut data = root.join("bench/suites/livemcpbench");
    let mut baseline = root.join("bench/search/baseline.json");
    let (mut json, mut check, mut broken) = (false, false, None);
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match *arg {
            "--json" => json = true,
            "--check" => check = true,
            "--data" => data = PathBuf::from(args.next()?),
            "--baseline" => baseline = PathBuf::from(args.next()?),
            "--broken" => {
                broken = Some(match *args.next()? {
                    "reversed" => Broken::Reversed,
                    "no-descriptions" => Broken::NoDescriptions,
                    _ => return None,
                });
            }
            _ => return None,
        }
    }
    Some(match evaluate(&data, broken) {
        Err(problem) => fail(&[problem]),
        Ok(report) => {
            if json {
                println!("{report:#}");
            } else {
                print!("{}", text(&report[SET]));
            }
            if !check {
                return Some(ExitCode::SUCCESS);
            }
            match read_baseline(&baseline).and_then(|old| compare(&old, &report)) {
                Err(problems) => fail(&problems),
                Ok(said) if json => {
                    eprintln!("{said}");
                    ExitCode::SUCCESS
                }
                Ok(said) => {
                    println!("{said}");
                    ExitCode::SUCCESS
                }
            }
        }
    })
}

fn fail(problems: &[String]) -> ExitCode {
    for problem in problems {
        eprintln!("search-eval: {problem}");
    }
    ExitCode::FAILURE
}

/// The bytes of `path`, called `name` in an error, and no more than
/// [`MAX_FILE_BYTES`].
fn read(path: &Path, name: &str) -> Result<Vec<u8>, String> {
    use std::io::Read as _;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(MAX_FILE_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|error| format!("cannot read {name}: {error}"))?;
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(format!("{name} is over {MAX_FILE_BYTES} bytes"));
    }
    Ok(bytes)
}

/// The array in the file `name` of `dir`, with the hash of its bytes.
fn read_array(dir: &Path, name: &str) -> Result<(String, Vec<Value>), String> {
    let bytes = read(&dir.join(name), name)?;
    match serde_json::from_slice(&bytes) {
        Ok(Value::Array(items)) if !items.is_empty() => Ok((file_hash(&bytes), items)),
        Ok(_) => Err(format!("{name} is no list, or an empty one")),
        Err(error) => Err(format!("{name} is no JSON: {error}")),
    }
}

/// `value`'s text under `key`, which must hold more than spaces.
fn filled<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value[key].as_str().filter(|text| !text.trim().is_empty())
}

fn load(dir: &Path, broken: Option<Broken>) -> Result<Data, String> {
    let (tools_hash, servers) = read_array(dir, TOOLS)?;
    let (tasks_hash, tasks) = read_array(dir, TASKS)?;
    let files = BTreeMap::from([(TOOLS, tools_hash), (TASKS, tasks_hash)]);

    let bad = |what: &str| format!("{TOOLS}: {what}");
    let mut listed = Vec::new();
    let mut names = BTreeMap::new();
    let mut taken = HashSet::new();
    for server in &servers {
        let parts = server["tools"]
            .as_object()
            .filter(|parts| !parts.is_empty())
            .ok_or_else(|| bad("a server without `tools`"))?;
        for (name, part) in parts {
            // What callgate's server names may not hold becomes `-`, as the
            // benchmark's harness names them.
            let name = name.replace(
                |c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'),
                "-",
            );
            if !taken.insert(name.clone()) {
                return Err(bad(&format!("two servers are named {name}")));
            }
            let tools = part["tools"]
                .as_array()
                .ok_or_else(|| bad(&format!("{name} has no list of tools")))?;
            for tool in tools {
                let tool_name = filled(tool, "name")
                    .ok_or_else(|| bad(&format!("{name} has a tool without a name")))?;
                let full = format!("{name}.{tool_name}");
                if !tool["inputSchema"].is_object()
                    || !(tool["description"].is_string() || tool["description"].is_null())
                {
                    return Err(bad(&format!("{full} has no schema, or a bad description")));
                }
                let mut held = json!({"name": tool_name, "inputSchema": tool["inputSchema"]});
                if broken != Some(Broken::NoDescriptions) {
                    held["description"] = tool["description"].clone();
                }
                let held = serde_json::from_value(held)
                    .map_err(|error| bad(&format!("{full} is no tool: {error}")))?;
                listed.push((name.clone(), held));
                if names.insert(full.clone(), tool_name.to_owned()).is_some() {
                    return Err(bad(&format!("{full} is listed twice")));
                }
            }
        }
    }
    let catalog = Catalog::new(listed);
    // The catalog leaves out a tool it cannot name; none may go unseen.
    if let Some(gone) = names.keys().find(|full| catalog.tool(full).is_none()) {
        return Err(bad(&format!("the catalog does not hold {gone}")));
    }
    Ok(Data {
        files,
        catalog,
        names,
        queries: queries(&tasks)?,
    })
}

fn queries(tasks: &[Value]) -> Result<Vec<Query>, String> {
    let bad = |what: &str| format!("{TASKS}: {what}");
    let mut ids = HashSet::new();
    tasks
        .iter()
        .map(|task| {
            let id = filled(task, "task_id").ok_or_else(|| bad("a task without a `task_id`"))?;
            if !ids.insert(id) {
                return Err(bad(&format!("two tasks have the id {id}")));
            }
            let need =
                |key| filled(task, key).ok_or_else(|| bad(&format!("task {id} has no `{key}`")));
            // One line for each tool: `3. add_paragraph`.
            let labels = filled(&task["Annotator Metadata"], "Tools")
                .ok_or_else(|| bad(&format!("task {id} names no tools")))?
                .lines()
                .map(|line| {
                    line.split_once('.')
                        .filter(|(number, _)| number.trim().parse::<u32>().is_ok())
                        .map(|(_, name)| name.trim().to_owned())
                        .filter(|name| !name.is_empty())
                        .ok_or_else(|| bad(&format!("task {id} has a tool line with no tool")))
                })
                .collect::<Result<_, _>>()?;
            Ok(Query {
                id: id.to_owned(),
                subset: need("category")?.to_owned(),
                text: need("Question")?.to_owned(),
                labels,
            })
        })
        .collect()
}

/// The sums of a set of queries.
#[derive(Default)]
struct Sum {
    queries: usize,
    found: [f64; 2],
}

impl Sum {
    fn add(&mut self, found: [f64; 2]) {
        self.queries += 1;
        for (sum, found) in self.found.iter_mut().zip(found) {
            *sum += found;
        }
    }

    /// Recall in points, to four decimals: one label of one query shows.
    #[allow(clippy::cast_precision_loss)]
    fn points(&self) -> [f64; 2] {
        self.found
            .map(|sum| (sum / self.queries as f64 * 1_000_000.0).round() / 10_000.0)
    }
}

/// The report, which is also what the baseline file holds.
fn evaluate(dir: &Path, broken: Option<Broken>) -> Result<Value, String> {
    let data = load(dir, broken)?;
    let known: HashSet<&str> = data.names.values().map(String::as_str).collect();
    let mut whole = Sum::default();
    let mut subsets: BTreeMap<&str, Sum> = BTreeMap::new();
    let mut left_out = Vec::new();
    let mut rankings = String::new();
    for query in &data.queries {
        let unknown: Vec<&String> = query
            .labels
            .iter()
            .filter(|label| !known.contains(label.as_str()))
            .collect();
        if !unknown.is_empty() {
            left_out.push(json!({"task": query.id, "tools": unknown}));
            continue;
        }
        let hits = if broken == Some(Broken::Reversed) {
            let mut hits = data.catalog.search(&query.text, None, MAX_RESULTS);
            hits.reverse();
            hits.truncate(10);
            hits
        } else {
            data.catalog.search(&query.text, None, 10)
        };
        let _ = writeln!(rankings, "{}", query.id);
        for hit in &hits {
            let _ = writeln!(rankings, "  {}", hit.tool);
        }
        #[allow(clippy::cast_precision_loss)]
        let found = [5, 10].map(|k| {
            let first: BTreeSet<&String> = hits
                .iter()
                .take(k)
                .filter_map(|hit| data.names.get(&hit.tool))
                .collect();
            let found = query.labels.iter().filter(|label| first.contains(label));
            found.count() as f64 / query.labels.len() as f64
        });
        whole.add(found);
        subsets.entry(&query.subset).or_default().add(found);
    }
    if whole.queries == 0 {
        return Err(format!("{TASKS}: no task names only tools of {TOOLS}"));
    }
    let subsets: Map<String, Value> = subsets
        .into_iter()
        .map(|(name, sum)| {
            let [at_5, at_10] = sum.points();
            (
                name.to_owned(),
                json!({"queries": sum.queries, "compared": sum.queries >= FLOOR,
                       "recall_at_5": at_5, "recall_at_10": at_10}),
            )
        })
        .collect();
    let [at_5, at_10] = whole.points();
    Ok(json!({SET: {
        "files": data.files,
        "tools": data.names.len(),
        "tasks": data.queries.len(),
        "queries": whole.queries,
        "left_out": left_out,
        "recall_at_5": at_5,
        "recall_at_10": at_10,
        "subsets": subsets,
        // Every query's first ten results: two machines that give the same
        // hash ranked every query the same way.
        "rankings": file_hash(rankings.as_bytes()),
    }}))
}

fn text(set: &Value) -> String {
    let mut out = String::new();
    let line = |name: &str, of: &Value, note: &str| {
        let [at_5, at_10] = RECALLS.map(|key| of[key].as_f64().unwrap_or_default());
        format!("  {name:12} recall@5 {at_5:8.4}  recall@10 {at_10:8.4}{note}\n")
    };
    let _ = writeln!(
        out,
        "{SET}: {} tools, {} of {} tasks",
        set["tools"], set["queries"], set["tasks"]
    );
    out.push_str(&line("all", set, ""));
    for (name, subset) in set["subsets"].as_object().into_iter().flatten() {
        let note = if subset["compared"] == true {
            format!("  ({} queries)", subset["queries"])
        } else {
            format!("  not compared ({} queries)", subset["queries"])
        };
        out.push_str(&line(name, subset, &note));
    }
    let _ = writeln!(out, "left out, for a tool that is not in the corpus:");
    for task in set["left_out"].as_array().into_iter().flatten() {
        let tools = task["tools"].as_array().into_iter().flatten();
        let tools: Vec<&str> = tools.filter_map(Value::as_str).collect();
        let _ = writeln!(
            out,
            "  {}: {}",
            task["task"].as_str().unwrap_or_default(),
            tools.join(", ")
        );
    }
    for (file, hash) in set["files"].as_object().into_iter().flatten() {
        let _ = writeln!(out, "{file}: {}", hash.as_str().unwrap_or_default());
    }
    let _ = writeln!(
        out,
        "rankings: {}",
        set["rankings"].as_str().unwrap_or_default()
    );
    out
}

fn read_baseline(path: &Path) -> Result<Value, Vec<String>> {
    let name = path.display().to_string();
    let bytes = read(path, &name).map_err(|problem| vec![problem])?;
    serde_json::from_slice(&bytes).map_err(|error| vec![format!("{name} is no JSON: {error}")])
}

/// What to say when `new` holds `old`, or everything that is wrong with it.
/// Other data, or other counts over the same data, is no fall: the two are
/// not comparable, which fails too.
fn compare(old: &Value, new: &Value) -> Result<String, Vec<String>> {
    let (old, new) = (&old[SET], &new[SET]);
    let mut problems = Vec::new();
    for key in ["files", "tools", "tasks", "queries", "left_out"] {
        if old[key] != new[key] {
            problems.push(format!(
                "not comparable: the baseline's `{key}` is {}, and now it is {}",
                old[key], new[key]
            ));
        }
    }
    // The whole, then each subset, with whether it is compared.
    let mut pairs = vec![(String::new(), old, new, true)];
    let sets = [old, new].map(|set| set["subsets"].as_object().cloned().unwrap_or_default());
    if !sets[0].keys().eq(sets[1].keys()) {
        problems.push("not comparable: the baseline has other `subsets`".to_owned());
    }
    for (name, now) in &sets[1] {
        let Some(then) = sets[0].get(name) else {
            continue;
        };
        if then["queries"] != now["queries"] {
            problems.push(format!(
                "not comparable: the baseline's {name} has {} queries, and now {}",
                then["queries"], now["queries"]
            ));
        }
        pairs.push((format!("{name}: "), then, now, now["compared"] == true));
    }
    if !problems.is_empty() {
        return Err(problems);
    }

    let mut said = Vec::new();
    for (name, then, now, compared) in pairs {
        for key in RECALLS {
            let (Some(was), Some(is)) = (then[key].as_f64(), now[key].as_f64()) else {
                problems.push(format!("not comparable: {name}the baseline has no {key}"));
                continue;
            };
            // Whole ten-thousandths: a fall of exactly 2 points passes.
            #[allow(clippy::cast_possible_truncation)]
            let fall = (was * 10_000.0).round() as i64 - (is * 10_000.0).round() as i64;
            let from_to = format!("from {was:.4} to {is:.4}");
            match fall {
                0 => {}
                _ if !compared => {}
                _ if fall > MAX_FALL => {
                    problems.push(format!("{name}{key} fell {from_to}, by more than 2 points"))
                }
                1.. => said.push(format!("{name}{key} fell {from_to}, within 2 points")),
                _ => said.push(format!(
                    "{name}{key} rose {from_to}; the baseline moves in a commit that says so"
                )),
            }
        }
    }
    if !problems.is_empty() {
        return Err(problems);
    }
    if old["rankings"] != new["rankings"] {
        said.push("the rankings are not the baseline's".to_owned());
    }
    if said.is_empty() {
        said.push("same as the baseline, every query's first ten results included".to_owned());
    }
    Ok(said.join("\n"))
}
