//! `cargo xtask search-eval` (DIS-005, #699): how much of what a query needs
//! the catalog's own search finds, on LiveMCPBench's tools and tasks.
//!
//! The ranking is [`Catalog::search`], what `search_tools` calls; there is no
//! other here. Recall@k is the share of a query's labeled tools among its
//! first k results, averaged over the queries. The queries are whole tasks,
//! not what a model types: the numbers compare two commits, and say little
//! about how well a model finds a tool.
//!
//! The committed file ([`Baseline`]) holds two things (ruled in 8174673423):
//! - the report, which is exactly what its commit gives: `--check` fails at
//!   any difference, on every machine, so a change that moves a ranking
//!   changes the file too, and two machines that rank otherwise show;
//! - the floor, which a fall is measured from. It moves only with
//!   `--move-floor`, so falls of less than the limit cannot add up unseen.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use callgate_catalog::lock::file_hash;
use callgate_catalog::{Catalog, MAX_QUERY_CHARS, MAX_RESULTS};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// The data set's name in the report.
const SET: &str = "livemcpbench";
const TOOLS: &str = "tools/LiveMCPTool/tools.json";
const TASKS: &str = "annotated_data/all_annotations.json";
/// Most bytes of one data file, or of the baseline.
const MAX_FILE_BYTES: u64 = 4 << 20;
/// A subset of fewer queries has no floor: one query can move it by more
/// than [`MAX_FALL`] (the ruling on #699).
const FLOOR: usize = 50;
/// The largest fall that passes, in ten-thousandths of a point.
const MAX_FALL: i64 = 2 * 10_000;
/// How the file is brought to what the commit gives, and its floor moved.
const REWRITE: &str = "cargo xtask search-eval --write";
const MOVE_FLOOR: &str = "cargo xtask search-eval --write --move-floor";

/// A ranking broken on purpose, to show that the comparison can fail.
#[derive(Clone, Copy, PartialEq)]
enum Broken {
    Reversed,
    NoDescriptions,
}

/// The committed file. Its types are in the order of their fields' names,
/// as a JSON object that is sorted has them.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Baseline {
    floor: Sets<Floor>,
    report: Sets<Report>,
}

/// One value for each data set.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Sets<T> {
    livemcpbench: T,
}

/// The recall numbers a fall is measured from: of the whole set, and of each
/// subset that is compared.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Floor {
    recall_at_10: f64,
    recall_at_5: f64,
    subsets: BTreeMap<String, Recall>,
}

#[derive(Serialize, Deserialize, Clone, Copy)]
#[serde(deny_unknown_fields)]
struct Recall {
    recall_at_10: f64,
    recall_at_5: f64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    /// Each file read, with the SHA-256 of the bytes that were read.
    files: BTreeMap<String, String>,
    left_out: LeftOut,
    queries: usize,
    /// Of every query's first ten results: two machines that give the same
    /// one ranked every query the same way.
    rankings: String,
    recall_at_10: f64,
    recall_at_5: f64,
    subsets: BTreeMap<String, Subset>,
    tasks: usize,
    tools: usize,
}

/// The tasks that are no query, by why.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct LeftOut {
    /// Longer than `search_tools` takes.
    too_long: Listed<TooLong>,
    /// It names a tool outside the corpus.
    unknown_tool: Listed<UnknownTool>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Listed<T> {
    count: usize,
    tasks: Vec<T>,
}

impl<T> From<Vec<T>> for Listed<T> {
    fn from(tasks: Vec<T>) -> Self {
        Self {
            count: tasks.len(),
            tasks,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TooLong {
    characters: usize,
    task: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct UnknownTool {
    task: String,
    tools: Vec<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Subset {
    compared: bool,
    queries: usize,
    recall_at_10: f64,
    recall_at_5: f64,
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
    files: BTreeMap<String, String>,
    catalog: Catalog,
    /// `server.tool` of each tool, to its name.
    names: BTreeMap<String, String>,
    queries: Vec<Query>,
}

/// `search-eval [--json] [--check | --write [--move-floor]] [--data <dir>]
/// [--baseline <file>] [--broken <how>]`; `None` for other arguments.
pub fn run(root: &Path, args: &[&str]) -> Option<ExitCode> {
    let mut data = root.join("bench/suites/livemcpbench");
    let mut file = root.join("bench/search/baseline.json");
    let (mut json, mut check, mut write, mut move_floor) = (false, false, false, false);
    let mut broken = None;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match *arg {
            "--json" => json = true,
            "--check" => check = true,
            "--write" => write = true,
            "--move-floor" => move_floor = true,
            "--data" => data = PathBuf::from(args.next()?),
            "--baseline" => file = PathBuf::from(args.next()?),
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
    // The floor moves only with the file, and the file never holds a ranking
    // broken on purpose.
    if (move_floor && !write) || (write && (check || broken.is_some())) {
        return None;
    }
    let report = match evaluate(&data, broken) {
        Ok(report) => report,
        Err(problem) => return Some(fail(&[problem])),
    };
    if json {
        print!("{}", laid_out(&report));
    } else {
        print!("{}", text(&report.livemcpbench));
    }
    let held = if check {
        compare(&file, &report)
    } else if write {
        rewrite(&file, &report, move_floor).and_then(|()| compare(&file, &report))
    } else {
        return Some(ExitCode::SUCCESS);
    };
    Some(match held {
        Err(problems) => fail(&problems),
        Ok(()) => {
            let said = "same as the baseline, every query's first ten results included";
            // With `--json`, stdout holds the document alone.
            if json {
                eprintln!("{said}");
            } else {
                println!("{said}");
            }
            ExitCode::SUCCESS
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
    let files = BTreeMap::from([
        (TOOLS.to_owned(), tools_hash),
        (TASKS.to_owned(), tasks_hash),
    ]);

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

fn evaluate(dir: &Path, broken: Option<Broken>) -> Result<Sets<Report>, String> {
    let data = load(dir, broken)?;
    let known: HashSet<&str> = data.names.values().map(String::as_str).collect();
    let mut whole = Sum::default();
    let mut subsets: BTreeMap<&str, Sum> = BTreeMap::new();
    let (mut too_long, mut unknown_tool) = (Vec::new(), Vec::new());
    let mut rankings = String::new();
    for query in &data.queries {
        let unknown: Vec<String> = query
            .labels
            .iter()
            .filter(|label| !known.contains(label.as_str()))
            .cloned()
            .collect();
        if !unknown.is_empty() {
            unknown_tool.push(UnknownTool {
                task: query.id.clone(),
                tools: unknown,
            });
            continue;
        }
        let characters = query.text.chars().count();
        if characters > MAX_QUERY_CHARS {
            too_long.push(TooLong {
                characters,
                task: query.id.clone(),
            });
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
        return Err(format!("{TASKS}: every task is left out"));
    }
    let subsets = subsets
        .into_iter()
        .map(|(name, sum)| {
            let [recall_at_5, recall_at_10] = sum.points();
            let subset = Subset {
                compared: sum.queries >= FLOOR,
                queries: sum.queries,
                recall_at_10,
                recall_at_5,
            };
            (name.to_owned(), subset)
        })
        .collect();
    let [recall_at_5, recall_at_10] = whole.points();
    Ok(Sets {
        livemcpbench: Report {
            left_out: LeftOut {
                too_long: too_long.into(),
                unknown_tool: unknown_tool.into(),
            },
            queries: whole.queries,
            rankings: file_hash(rankings.as_bytes()),
            recall_at_10,
            recall_at_5,
            subsets,
            tasks: data.queries.len(),
            tools: data.names.len(),
            files: data.files,
        },
    })
}

fn text(report: &Report) -> String {
    let line = |name: &str, at_5: f64, at_10: f64, note: &str| {
        format!("  {name:12} recall@5 {at_5:8.4}  recall@10 {at_10:8.4}{note}\n")
    };
    let mut out = format!(
        "livemcpbench: {} tools, {} of {} tasks\n",
        report.tools, report.queries, report.tasks
    );
    out.push_str(&line("all", report.recall_at_5, report.recall_at_10, ""));
    for (name, subset) in &report.subsets {
        let queries = subset.queries;
        let note = if subset.compared {
            format!("  ({queries} queries)")
        } else {
            format!("  not compared ({queries} queries)")
        };
        out.push_str(&line(name, subset.recall_at_5, subset.recall_at_10, &note));
    }
    out.push_str("left out, for a tool that is not in the corpus:\n");
    for UnknownTool { task, tools } in &report.left_out.unknown_tool.tasks {
        let _ = writeln!(out, "  {task}: {}", tools.join(", "));
    }
    let _ = writeln!(
        out,
        "left out, for more than the {MAX_QUERY_CHARS} characters `search_tools` takes:"
    );
    for TooLong { task, characters } in &report.left_out.too_long.tasks {
        let _ = writeln!(out, "  {task}: {characters} characters");
    }
    for (file, hash) in &report.files {
        let _ = writeln!(out, "{file}: {hash}");
    }
    let _ = writeln!(out, "rankings: {}", report.rankings);
    out
}

/// `value` as the file and `--json` hold it.
fn laid_out(value: &impl Serialize) -> String {
    let text = serde_json::to_string_pretty(value).expect("plain data is JSON");
    format!("{text}\n")
}

/// The committed file, read strictly: every key once and no other, each
/// recall from 0 to 100, and the bytes as [`rewrite`] lays them out.
fn read_file(path: &Path) -> Result<Baseline, String> {
    let name = path.display().to_string();
    let bytes = read(path, &name)?;
    let file: Baseline = serde_json::from_slice(&bytes)
        .map_err(|error| format!("{name} is no baseline: {error}"))?;
    let floor = &file.floor.livemcpbench;
    let report = &file.report.livemcpbench;
    let subsets = floor.subsets.values();
    let held = report.subsets.values();
    let recalls = [floor.recall_at_5, floor.recall_at_10]
        .into_iter()
        .chain([report.recall_at_5, report.recall_at_10])
        .chain(subsets.flat_map(|s| [s.recall_at_5, s.recall_at_10]))
        .chain(held.flat_map(|s| [s.recall_at_5, s.recall_at_10]));
    for recall in recalls {
        if !(0.0..=100.0).contains(&recall) {
            return Err(format!("{name}: {recall} is no recall from 0 to 100"));
        }
    }
    // A key given twice in a map, which reading alone would let pass, or
    // text that no command wrote.
    if laid_out(&file).as_bytes() != bytes {
        return Err(format!("{name} is not as `{REWRITE}` lays it out"));
    }
    Ok(file)
}

/// Writes `report` to the file at `path`. Its floor stays as it is, unless
/// `move_floor` says to make it `report`'s own numbers.
fn rewrite(path: &Path, report: &Sets<Report>, move_floor: bool) -> Result<(), Vec<String>> {
    let now = &report.livemcpbench;
    let floor = if move_floor {
        let compared = now.subsets.iter().filter(|(_, subset)| subset.compared);
        Floor {
            recall_at_10: now.recall_at_10,
            recall_at_5: now.recall_at_5,
            subsets: compared
                .map(|(name, subset)| (name.clone(), subset.recall()))
                .collect(),
        }
    } else {
        let old = read_file(path)
            .map_err(|problem| vec![problem, format!("`{MOVE_FLOOR}` writes it anew")])?;
        let other = other_data(&old.report.livemcpbench, now);
        if !other.is_empty() {
            return Err(other);
        }
        old.floor.livemcpbench
    };
    let file = json!({"floor": {SET: floor}, "report": report});
    // Read back as what it is, so the file's one layout is `Baseline`'s.
    let file: Baseline = serde_json::from_value(file).expect("a baseline");
    std::fs::write(path, laid_out(&file))
        .map_err(|error| vec![format!("cannot write {}: {error}", path.display())])
}

impl Subset {
    fn recall(&self) -> Recall {
        Recall {
            recall_at_10: self.recall_at_10,
            recall_at_5: self.recall_at_5,
        }
    }
}

/// Why the two reports are of other data: a floor says nothing then.
fn other_data(old: &Report, new: &Report) -> Vec<String> {
    if old.files == new.files {
        return Vec::new();
    }
    let mut problems = Vec::new();
    let [was, is] = [&old.files, &new.files].map(|files| json!(files));
    differences("files", &was, &is, &mut problems);
    problems.insert(
        0,
        format!("not comparable: the file is of other data. `{MOVE_FLOOR}` starts anew"),
    );
    problems
}

/// Holds `report` against the committed file at `path`: the same in every
/// value, and no number more than [`MAX_FALL`] under its floor.
fn compare(path: &Path, report: &Sets<Report>) -> Result<(), Vec<String>> {
    let file = read_file(path).map_err(|problem| vec![problem])?;
    let (old, new) = (&file.report.livemcpbench, &report.livemcpbench);
    let mut problems = other_data(old, new);
    if !problems.is_empty() {
        return Err(problems);
    }
    differences(SET, &json!(old), &json!(new), &mut problems);
    if !problems.is_empty() {
        problems.push(format!(
            "the file holds what its commit gives, exactly: `{REWRITE}` writes it"
        ));
    }

    let floor = &file.floor.livemcpbench;
    let mut fell = Vec::new();
    let whole = Recall {
        recall_at_10: new.recall_at_10,
        recall_at_5: new.recall_at_5,
    };
    let whole_floor = Recall {
        recall_at_10: floor.recall_at_10,
        recall_at_5: floor.recall_at_5,
    };
    falls("", whole_floor, whole, &mut fell);
    for (name, subset) in new.subsets.iter().filter(|(_, subset)| subset.compared) {
        match floor.subsets.get(name) {
            Some(under) => falls(&format!("{name}: "), *under, subset.recall(), &mut fell),
            None => fell.push(format!("{name} is compared and has no floor")),
        }
    }
    for name in floor.subsets.keys() {
        if !new.subsets.get(name).is_some_and(|subset| subset.compared) {
            fell.push(format!("{name} has a floor and is not compared"));
        }
    }
    if !fell.is_empty() {
        problems.append(&mut fell);
        problems.push(format!(
            "the floor moves only on purpose, in a commit that says why: `{MOVE_FLOOR}`"
        ));
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

/// Says each number of `now` that is more than [`MAX_FALL`] under `floor`.
fn falls(name: &str, floor: Recall, now: Recall, fell: &mut Vec<String>) {
    for (key, was, is) in [
        ("recall_at_5", floor.recall_at_5, now.recall_at_5),
        ("recall_at_10", floor.recall_at_10, now.recall_at_10),
    ] {
        // Whole ten-thousandths: a fall of exactly 2 points passes.
        #[allow(clippy::cast_possible_truncation)]
        let fall = (was * 10_000.0).round() as i64 - (is * 10_000.0).round() as i64;
        if fall > MAX_FALL {
            fell.push(format!(
                "{name}{key} fell from its floor {was:.4} to {is:.4}, by more than 2 points"
            ));
        }
    }
}

/// Says each value that differs between `old`, the file's, and `new`.
fn differences(at: &str, old: &Value, new: &Value, out: &mut Vec<String>) {
    match (old, new) {
        (Value::Object(was), Value::Object(is)) => {
            let keys: BTreeSet<&String> = was.keys().chain(is.keys()).collect();
            for key in keys {
                differences(&format!("{at}.{key}"), &old[key], &new[key], out);
            }
        }
        _ if old == new => {}
        _ => out.push(format!(
            "{at} is {old} in the file, and this commit gives {new}"
        )),
    }
}
