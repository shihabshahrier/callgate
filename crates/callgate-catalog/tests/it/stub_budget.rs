//! TYP-001 (#349): the stub generator's visit budget, as ruled on #349.
//!
//! The generator followed every `allOf` member and every `$ref` again at
//! each level, with no memory of what it had visited, to depth 16: a small
//! schema made it do `fan^depth` visits, on a tokio worker, for a pinned
//! tool. The ruling:
//!
//! - one counter per tool stub (input and output schema together),
//!   incremented at every node the generator enters, whatever led there;
//! - a budget of [`MAX_STUB_VISITS`] (65,536). Past it the generator stops,
//!   and the tool's stub is the one a refused schema gets: no parameters,
//!   `Any`, and a constant reason in the docstring, with no server text;
//! - no memo of visited definitions.
//!
//! Every stub here is written on a 2 MiB thread, as `serve`'s callers do,
//! with a time limit. The fan shape is never built above fan 5 (#349).

use std::sync::mpsc;
use std::time::{Duration, Instant};

use callgate_catalog::{
    MAX_STUB_VISITS, python_stub, python_tool_stub, python_tool_stub_checked, stub_visits,
};
use rmcp::model::Tool;
use serde_json::{Map, Value, json};

/// tokio's worker threads have 2 MiB.
const WORKER_STACK: usize = 2 * 1024 * 1024;

/// What the docstring says of a tool over the budget (#349).
const REASON: &str = "too large to describe";

/// `f` on a thread with a worker's stack: its answer and how long it took,
/// or `None` past `limit`.
fn on_worker<T: Send + 'static>(
    limit: Duration,
    f: impl FnOnce() -> T + Send + 'static,
) -> Option<(T, Duration)> {
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .stack_size(WORKER_STACK)
        .spawn(move || {
            let started = Instant::now();
            let out = f();
            let _ = tx.send((out, started.elapsed()));
        })
        .expect("spawn");
    rx.recv_timeout(limit).ok()
}

/// Criterion 1's stub, made five times on a worker of its own, 100 ms
/// apart: the last stub, once the fastest of the five took under 2 s (#415;
/// testing.md, "Budget tests"). Slower code is slower every time; a busy
/// box slows some of the five, not the fastest.
fn fastest_of_five<F: FnOnce() -> String + Send + 'static>(make: impl Fn() -> F) -> String {
    let mut times = Vec::with_capacity(5);
    let mut stub = String::new();
    for _ in 0..5 {
        std::thread::sleep(Duration::from_millis(100));
        let (made, took) =
            on_worker(Duration::from_secs(30), make()).expect("the stub within 30 s");
        times.push(took);
        stub = made;
    }
    times.sort();
    // Shown with `--success-output`, for the numbers a run had.
    eprintln!("each stub, fastest first: {times:?}");
    assert!(
        times[0] < Duration::from_secs(2),
        "took {:?} in the fastest of five ({times:?})",
        times[0]
    );
    stub
}

fn tool(name: &str, input: Value) -> Tool {
    serde_json::from_value(json!({"name": name, "description": "A tool.", "inputSchema": input}))
        .expect("a tool")
}

/// #349's shape: 8 definitions, each `{"allOf": [fan × {"$ref": next}]}`,
/// the last an object with one property, `deep_field`. The generator reads
/// the last definition `fan`^8 times. Never above fan 5.
fn fan(fan: usize) -> Value {
    assert!(fan <= 5, "#349: the fan shape is never built above fan 5");
    let mut defs = Map::new();
    for i in 0..8 {
        let members: Vec<Value> = (0..fan)
            .map(|_| json!({"$ref": format!("#/$defs/a{}", i + 1)}))
            .collect();
        defs.insert(format!("a{i}"), json!({"allOf": members}));
    }
    defs.insert(
        "a8".to_owned(),
        json!({"type": "object", "properties": {"deep_field": {"type": "string"}}}),
    );
    json!({"type": "object", "properties": {"p": {"$ref": "#/$defs/a0"}}, "$defs": defs})
}

/// A counted chain, not a fan: one parameter whose `type` lists `"string"`
/// `entries` times. The generator enters the input schema (1), the
/// parameter (1) and each entry (1): `entries + 2` visits, in one array.
fn counted(entries: usize) -> Value {
    let kinds: Vec<Value> = (0..entries).map(|_| json!("string")).collect();
    json!({"type": "object", "properties": {"x": {"type": kinds}}, "required": ["x"]})
}

/// A plain tool, whose stub must stay right next to one over the budget.
fn plain() -> Tool {
    tool(
        "after",
        json!({"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}),
    )
}

/// The `def` of `function` in `stub`, up to the next `def` or class.
fn function<'s>(stub: &'s str, function: &str) -> &'s str {
    let start = stub
        .find(&format!("def {function}("))
        .unwrap_or_else(|| panic!("no def {function} in:\n{stub}"));
    let rest = &stub[start..];
    let end = rest[1..]
        .find("\ndef ")
        .or_else(|| rest[1..].find("\nclass "))
        .map_or(rest.len(), |at| at + 1);
    &rest[..end]
}

#[test]
fn typ_001_a_fan_over_the_budget_is_any_with_the_reason_and_the_next_stub_is_right() {
    // Criterion 1: fan 5 over 8 levels (390,625 visits of the last
    // definition) stops at the budget: the tool's stub is `Any` with the
    // reason, in under 2 s in a debug build, and the next tool's stub in
    // the same module is right.
    //
    // The 2 s is a budget test's (#415; testing.md, "Budget tests"): each
    // stub is made five times, 100 ms apart, and the fastest is held to it.
    let stub = fastest_of_five(|| {
        let tools = vec![tool("fanned", fan(5)), plain()];
        move || python_stub("svc", &tools)
    });
    let fanned = function(&stub, "fanned");
    assert!(
        fanned.contains("def fanned(**kwargs: Any) -> Any:"),
        "{fanned}"
    );
    assert!(fanned.contains(REASON), "{fanned}");
    assert!(fanned.contains("`get_tool`"), "{fanned}");
    // No partial types: nothing the stopped walk reached is in the stub.
    assert!(
        !stub.contains("deep_field"),
        "a partial type was kept:\n{stub}"
    );
    assert!(
        !stub.contains("class A"),
        "a partial class was kept:\n{stub}"
    );
    let after = function(&stub, "after");
    assert!(after.contains("def after(*, name: str)"), "{after}");
    assert!(!after.contains(REASON), "{after}");

    // The walk stops soon after the budget, and is not only replaced once
    // done: fan 5 walked to its end takes about 1.1 s, under the bound
    // above, but a fan of 32 would take weeks. Past the budget, each loop
    // still in progress tries its remaining members once.
    let visits = stub_visits(&tool("fanned", fan(5)));
    assert!(
        visits > MAX_STUB_VISITS && visits < MAX_STUB_VISITS + 1_000,
        "{visits} visits: the walk did not stop at the budget"
    );

    // One tool alone (`get_tool`'s stub) is the same.
    let stub = fastest_of_five(|| {
        let alone = tool("fanned", fan(5));
        move || python_tool_stub("svc", &alone)
    });
    assert!(stub.contains("def fanned(**kwargs: Any) -> Any:"), "{stub}");
    assert!(stub.contains(REASON), "{stub}");
}

#[test]
fn typ_001_a_fan_within_the_budget_keeps_its_real_types() {
    // Below the budget the walk is unchanged: fan 3 (6,561 visits of the
    // last definition) still gives the merged class.
    let one = tool("fanned", fan(3));
    let (stub, _) = on_worker(Duration::from_secs(30), move || {
        python_tool_stub("svc", &one)
    })
    .expect("the stub within 30 s");
    assert!(stub.contains("deep_field: NotRequired[str]"), "{stub}");
    assert!(!stub.contains(REASON), "{stub}");
}

#[test]
fn typ_001_a_walk_of_exactly_the_budget_completes_and_one_visit_more_is_any() {
    // Criterion 2, with a counted chain: exactly the budget completes with
    // real types; one visit more gives `Any`.
    let exact = tool("exact", counted(MAX_STUB_VISITS - 2));
    let over = tool("over", counted(MAX_STUB_VISITS - 1));
    assert_eq!(stub_visits(&exact), MAX_STUB_VISITS);
    assert!(stub_visits(&over) > MAX_STUB_VISITS);
    let (stubs, _) = on_worker(Duration::from_secs(60), move || {
        (
            python_tool_stub("svc", &exact),
            python_tool_stub("svc", &over),
        )
    })
    .expect("the stubs within 60 s");
    assert!(
        stubs.0.contains("def exact(*, x: str) -> Any:"),
        "{}",
        &stubs.0[..stubs.0.len().min(600)]
    );
    assert!(!stubs.0.contains(REASON));
    assert!(
        stubs.1.contains("def over(**kwargs: Any) -> Any:"),
        "{}",
        &stubs.1[..stubs.1.len().min(600)]
    );
    assert!(stubs.1.contains(REASON));
}

#[test]
fn typ_001_the_budget_counts_input_and_output_together() {
    // One counter per tool stub: an input schema and an output schema that
    // each fit, but not together, are over the budget.
    let half = MAX_STUB_VISITS / 2;
    let kinds: Vec<Value> = (0..half).map(|_| json!("string")).collect();
    let both: Tool = serde_json::from_value(json!({
        "name": "both",
        "inputSchema": counted(half),
        "outputSchema": {"type": "object", "properties": {"y": {"type": kinds}}},
    }))
    .expect("a tool");
    assert!(stub_visits(&both) > MAX_STUB_VISITS);
    let (stub, _) = on_worker(Duration::from_secs(60), move || {
        python_tool_stub("svc", &both)
    })
    .expect("the stub within 60 s");
    assert!(
        stub.contains("def both(**kwargs: Any) -> Any:"),
        "{}",
        &stub[..stub.len().min(600)]
    );
    assert!(stub.contains(REASON));
}

#[test]
fn typ_001_the_reason_holds_no_server_text() {
    // The reason is constant: the server's own text over the budget, a
    // description or a name inside the schema, is not in it. The tool's
    // description stays, as for any stub.
    let mut schema = fan(5);
    schema["$defs"]["a8"]["description"] = json!("SERVER-TEXT-IN-SCHEMA");
    let one = tool("fanned", schema);
    let (stub, _) = on_worker(Duration::from_secs(30), move || {
        python_tool_stub("svc", &one)
    })
    .expect("the stub within 30 s");
    assert!(stub.contains(REASON), "{stub}");
    assert!(!stub.contains("SERVER-TEXT-IN-SCHEMA"), "{stub}");
}

/// Tools of every fixture this crate and the testkit keep, and recursive
/// schemas of the forms real servers send.
fn real_tools() -> Vec<(String, Tool)> {
    let mut tools = Vec::new();
    let root = env!("CARGO_MANIFEST_DIR");
    let dir = format!("{root}/tests/fixtures/schemas");
    let mut paths: Vec<_> = std::fs::read_dir(&dir)
        .expect("fixtures")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    paths.sort();
    for path in paths {
        let text = std::fs::read_to_string(&path).expect("a fixture");
        let listed: Vec<Tool> = serde_json::from_str(&text).expect("tools");
        for one in listed {
            tools.push((format!("{}:{}", path.display(), one.name), one));
        }
    }
    let scenarios = format!("{root}/../callgate-testkit/scenarios");
    let mut paths: Vec<_> = std::fs::read_dir(&scenarios)
        .expect("scenarios")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
        .collect();
    paths.sort();
    for path in paths {
        let text = std::fs::read_to_string(&path).expect("a scenario");
        let scenario: Value = serde_json::from_str(&text).expect("JSON");
        for wire in scenario["tools"].as_array().into_iter().flatten() {
            if let Ok(one) = serde_json::from_value::<Tool>(wire.clone()) {
                tools.push((format!("{}:{}", path.display(), one.name), one));
            }
        }
    }
    // Recursive schemas as servers send them: a pydantic tree with a
    // self-reference, mutual recursion through `anyOf`, a JSON value type,
    // and a filter language whose definitions nest through `allOf`.
    let recursive = [
        json!({"type": "object", "properties": {"root": {"$ref": "#/$defs/Node"}},
               "$defs": {"Node": {"type": "object", "title": "Node",
                 "properties": {"name": {"type": "string"},
                   "children": {"type": "array", "items": {"$ref": "#/$defs/Node"}}},
                 "required": ["name"]}}}),
        json!({"type": "object", "properties": {"expr": {"$ref": "#/$defs/Expr"}},
               "$defs": {
                 "Expr": {"anyOf": [{"$ref": "#/$defs/And"}, {"$ref": "#/$defs/Or"}, {"$ref": "#/$defs/Leaf"}]},
                 "And": {"type": "object", "properties": {"and": {"type": "array", "items": {"$ref": "#/$defs/Expr"}}}},
                 "Or": {"type": "object", "properties": {"or": {"type": "array", "items": {"$ref": "#/$defs/Expr"}}}},
                 "Leaf": {"type": "object", "properties": {"field": {"type": "string"}, "value": {}}}}}),
        json!({"type": "object", "properties": {"value": {"$ref": "#/$defs/Json"}},
               "$defs": {"Json": {"anyOf": [{"type": "string"}, {"type": "number"}, {"type": "boolean"},
                 {"type": "null"}, {"type": "array", "items": {"$ref": "#/$defs/Json"}},
                 {"type": "object", "additionalProperties": {"$ref": "#/$defs/Json"}}]}}}),
        json!({"type": "object", "properties": {"filter": {"$ref": "#/$defs/Filter"}},
               "$defs": {
                 "Base": {"type": "object", "properties": {"property": {"type": "string"}}},
                 "Text": {"allOf": [{"$ref": "#/$defs/Base"}, {"type": "object", "properties": {"contains": {"type": "string"}}}]},
                 "Filter": {"allOf": [{"$ref": "#/$defs/Text"}, {"type": "object", "properties": {
                   "and": {"type": "array", "items": {"$ref": "#/$defs/Filter"}},
                   "or": {"type": "array", "items": {"$ref": "#/$defs/Filter"}}}}]}}}),
    ];
    for (i, schema) in recursive.into_iter().enumerate() {
        tools.push((
            format!("recursive {i}"),
            tool(&format!("recursive_{i}"), schema),
        ));
    }
    tools
}

#[test]
fn typ_001_every_fixture_and_recursive_schema_is_within_the_budget() {
    // Criterion 4: real schemas stay inside the budget, with their real
    // stubs; the largest count is printed.
    let tools = real_tools();
    assert!(tools.len() > 40, "only {} tools", tools.len());
    let mut largest = (0, String::new());
    for (name, one) in &tools {
        let visits = stub_visits(one);
        assert!(visits <= MAX_STUB_VISITS, "{name}: {visits} visits");
        if visits > largest.0 {
            largest = (visits, name.clone());
        }
        let stub = python_tool_stub("svc", one);
        assert!(!stub.contains(REASON), "{name}:\n{stub}");
    }
    println!(
        "LARGEST {} visits ({name}) of {} tools; the budget is {MAX_STUB_VISITS}",
        largest.0,
        tools.len(),
        name = largest.1
    );
}

#[test]
fn typ_001_the_names_a_stopped_walk_reserved_are_free_for_the_next_tool() {
    // Tester's review of #353: nothing the stopped walk made is kept, its
    // classes and also the names it reserved. A tool after it, with the
    // same definitions at fan 1, gets the stub it gets alone: its classes
    // keep their own names, with no `_2`.
    let with = vec![tool("fanned", fan(5)), tool("after", fan(1))];
    let alone = vec![tool("after", fan(1))];
    let (stubs, _) = on_worker(Duration::from_secs(30), move || {
        (python_stub("svc", &with), python_stub("svc", &alone))
    })
    .expect("the stubs within 30 s");
    let (with, alone) = stubs;
    assert!(alone.contains("deep_field"), "fan 1 is typed:\n{alone}");
    assert_eq!(
        function(&with, "after"),
        function(&alone, "after"),
        "the next tool's stub changed:\n{with}"
    );
    let classes = |stub: &str| -> Vec<String> {
        stub.lines()
            .filter(|line| line.starts_with("class "))
            .map(str::to_owned)
            .collect()
    };
    assert_eq!(classes(&with), classes(&alone), "{with}");
}

#[test]
fn typ_001_a_module_of_10000_small_tools_is_written_within_5_s() {
    // F1 of the architect's design review of #353: undoing a stopped walk
    // costs what that walk claimed, not what the module holds. A module of
    // 10,000 tools (`listing_tools`' most), each with one string parameter,
    // is written within 5 s in the test profile, on the CPU clock of the
    // thread that writes it (#452): a path that only computes, so the time
    // it waited for a CPU is no part of it (testing.md, "Budget tests").
    let tools: Vec<Tool> = (0..10_000)
        .map(|i| {
            tool(
                &format!("tool_{i:05}"),
                json!({"type": "object", "properties": {"q": {"type": "string"}}}),
            )
        })
        .collect();
    // The 60 s are a hang guard, not the budget.
    let ((stub, took), _) = on_worker(Duration::from_secs(60), move || {
        let started = crate::search::running();
        let stub = python_stub("svc", &tools);
        (stub, crate::search::running().saturating_sub(started))
    })
    .expect("a module stub of 10,000 tools before the hang guard");
    eprintln!("the module took {took:?} of its thread's CPU time");
    assert!(took < Duration::from_secs(5), "took {took:?}");
    for name in ["tool_00000", "tool_05000", "tool_09999"] {
        assert!(
            stub.contains(&format!("def {name}(")),
            "{name} is not in the stub"
        );
    }
    assert!(!stub.contains(REASON), "a small tool went over the budget");
}

/// F3 of the design review of #353: the stub `get_tool` writes says itself
/// whether its tool went over the budget, by the one walk that wrote it,
/// and agrees with the count at the budget, one past it, for a fan and for
/// a plain tool. Its text is the tool's stub as ever.
#[test]
fn typ_001_the_stub_says_whether_its_tool_went_over_the_budget() {
    let cases = vec![
        (
            "at the budget",
            tool("chain", counted(MAX_STUB_VISITS - 2)),
            false,
        ),
        (
            "one past it",
            tool("chain", counted(MAX_STUB_VISITS - 1)),
            true,
        ),
        ("a fan of 5", tool("fanned", fan(5)), true),
        ("a plain tool", plain(), false),
    ];
    let checked = on_worker(Duration::from_secs(30), move || {
        cases
            .into_iter()
            .map(|(what, tool, over)| {
                let stub = python_tool_stub_checked("svc", &tool, None, None);
                let counted = stub_visits(&tool) > MAX_STUB_VISITS;
                (
                    what,
                    over,
                    stub.over_budget,
                    counted,
                    stub.text == python_tool_stub("svc", &tool),
                )
            })
            .collect::<Vec<_>>()
    })
    .expect("within 30 s")
    .0;
    for (what, over, said, counted, same) in checked {
        assert_eq!(said, over, "{what}: the stub's own answer");
        assert_eq!(said, counted, "{what}: the stub and the count disagree");
        assert!(same, "{what}: the text is not the tool's stub");
    }
}
