//! #404: a server's one naming, as the stub writer takes it (items 4 and 5
//! of the architect's review of #416).
//!
//! - The names given to `python_module_stub_named` and
//!   `python_tool_stub_named` are written into `def` lines as they are, so
//!   each is checked: one name for each tool, each an identifier
//!   (`identifier(name) == name`), and none an import's or one given before
//!   it. Otherwise nothing is written.
//! - A changed tool's reserved name is taken by nothing the module writes,
//!   classes included.
//! - `python_functions` claims distinct names, each an identifier within
//!   the bound, for the 10,000 names a listing may hold, all mapping to one
//!   identifier. Its probe is linear; a test cannot assert time, so the
//!   architect checks that by reading.
//! - A catalog leaves out a tool whose given name is refused: it is never
//!   named some other way.

use std::collections::HashSet;

use callgate_catalog::{
    Catalog, Detail, NameError, python_functions, python_module_stub_named, python_tool_stub_named,
};
use callgate_proto::python::{MAX_IDENTIFIER_CHARS, identifier};
use rmcp::model::Tool;
use serde_json::json;

fn tool(name: &str) -> Tool {
    tool_with(
        name,
        json!({"type": "object", "properties": {"n": {"type": "integer"}}}),
    )
}

fn tool_with(name: &str, input_schema: serde_json::Value) -> Tool {
    serde_json::from_value(json!({
        "name": name,
        "description": "A tool.",
        "inputSchema": input_schema,
    }))
    .expect("tool")
}

fn names(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

/// The names of a stub's top-level `def`s and `class`es.
fn defined(stub: &str) -> Vec<String> {
    stub.lines()
        .filter_map(|line| {
            line.strip_prefix("def ")
                .or_else(|| line.strip_prefix("class "))
        })
        .filter_map(|rest| rest.split(['(', ':']).next())
        .map(str::to_owned)
        .collect()
}

#[test]
fn typ_001_a_module_named_with_one_name_too_few_or_too_many_is_refused() {
    let tools = [tool("a"), tool("b")];
    let notes = [None, None];
    for given in [names(&["a"]), names(&["a", "b", "c"]), Vec::new()] {
        assert_eq!(
            python_module_stub_named("svc", &tools, &given, &[], &notes, None).map(|_| ()),
            Err(NameError::Count {
                tools: 2,
                names: given.len()
            }),
            "{given:?}"
        );
    }
}

#[test]
fn typ_001_a_name_that_is_not_an_identifier_is_refused_and_nothing_is_written() {
    let long = "a".repeat(MAX_IDENTIFIER_CHARS + 1);
    for name in [
        "get-issue",
        "a(b",
        "x):\n    import os\ndef y(",
        "1st",
        "from",
        "",
        " a",
        "é",
        long.as_str(),
    ] {
        assert_eq!(
            python_module_stub_named("svc", &[tool("t")], &names(&[name]), &[], &[None], None)
                .map(|_| ()),
            Err(NameError::NotAnIdentifier { index: 0 }),
            "{name:?}"
        );
        assert_eq!(
            python_tool_stub_named("svc", &tool("t"), name, None, None).map(|_| ()),
            Err(NameError::NotAnIdentifier { index: 0 }),
            "{name:?}"
        );
        // A reserved name is checked as a tool's is: it comes after the
        // tools' names.
        assert_eq!(
            python_module_stub_named(
                "svc",
                &[tool("t")],
                &names(&["t"]),
                &names(&[name]),
                &[None],
                None
            )
            .map(|_| ()),
            Err(NameError::NotAnIdentifier { index: 1 }),
            "reserved {name:?}"
        );
    }
}

#[test]
fn typ_001_a_name_given_twice_or_an_imports_is_refused() {
    let tools = [tool("a"), tool("b")];
    let notes = [None, None];
    let refused = |given: &[&str], reserved: &[&str]| {
        python_module_stub_named("svc", &tools, &names(given), &names(reserved), &notes, None)
            .map(|_| ())
    };
    assert_eq!(
        refused(&["a", "a"], &[]),
        Err(NameError::Taken { index: 1 })
    );
    assert_eq!(
        refused(&["a", "b"], &["b"]),
        Err(NameError::Taken { index: 2 })
    );
    assert_eq!(
        refused(&["Any", "b"], &[]),
        Err(NameError::Taken { index: 0 })
    );
    assert_eq!(
        refused(&["a", "b"], &["TypedDict"]),
        Err(NameError::Taken { index: 2 })
    );
    assert_eq!(
        python_tool_stub_named("svc", &tool("t"), "Literal", None, None).map(|_| ()),
        Err(NameError::Taken { index: 0 })
    );
    // Names that hold are written as given.
    let stub = refused(&["a", "b_2"], &["b"]);
    assert_eq!(stub, Ok(()));
}

#[test]
fn typ_001_a_changed_tools_reserved_name_is_not_taken_by_a_generated_class() {
    // The offered tool's parameter is an object titled `Issue`, whose class
    // would be named `Issue`; the server's changed tool `Issue` has that
    // name reserved for its bare `def`, which the caller writes after the
    // module and which would replace the class.
    let offered = tool_with(
        "file_issue",
        json!({
            "type": "object",
            "properties": {
                "issue": {
                    "type": "object",
                    "title": "Issue",
                    "properties": {"title": {"type": "string"}}
                }
            }
        }),
    );
    let stub = python_module_stub_named(
        "svc",
        &[offered],
        &names(&["file_issue"]),
        &names(&["Issue"]),
        &[None],
        None,
    )
    .expect("the names hold");
    let defined = defined(&stub.text);
    assert!(
        defined.iter().any(|name| name == "file_issue"),
        "{defined:?}\n{}",
        stub.text
    );
    assert!(
        !defined.iter().any(|name| name == "Issue"),
        "a class took the reserved name: {defined:?}\n{}",
        stub.text
    );
    assert!(
        defined.iter().any(|name| name.starts_with("Issue")),
        "the class is named from its title still: {defined:?}\n{}",
        stub.text
    );
}

#[test]
fn typ_001_ten_thousand_names_that_map_to_one_identifier_get_distinct_names() {
    // 10,000 distinct names, the most a listing holds, each `a` and 13
    // separators, `-` or `.`: every one maps to `a_a_..._a`.
    let listed: Vec<Tool> = (0..10_000u32)
        .map(|n| {
            let name: String = (0..14)
                .map(|bit| {
                    let separator = if n >> bit & 1 == 1 { '.' } else { '-' };
                    if bit == 13 {
                        "a".to_owned()
                    } else {
                        format!("a{separator}")
                    }
                })
                .collect();
            tool(&name)
        })
        .collect();
    let functions = python_functions(&listed);
    assert_eq!(functions.len(), listed.len());
    let distinct: HashSet<&String> = functions.iter().collect();
    assert_eq!(distinct.len(), functions.len(), "a name given twice");
    let base = "a_".repeat(13) + "a";
    assert_eq!(functions[0], base);
    for (index, function) in functions.iter().enumerate().skip(1) {
        assert_eq!(*function, format!("{base}_{}", index + 1));
    }
}

#[test]
fn typ_001_every_claimed_name_is_its_own_identifier_within_the_bound() {
    // Long names that map alike, a long name with a digit first, and names
    // that already are the suffixed forms: each claimed name is an
    // identifier of at most the bound, so the stub writer takes it.
    let long = "x".repeat(128);
    let long_dotted = format!("{}.", "x".repeat(127));
    let digit_first = format!("1{}", "y".repeat(127));
    let digit_first_dash = format!("1{}-", "y".repeat(126));
    let taken_suffix = format!("{}_2", "x".repeat(62));
    let listed: Vec<Tool> = [
        long.as_str(),
        long_dotted.as_str(),
        taken_suffix.as_str(),
        digit_first.as_str(),
        digit_first_dash.as_str(),
        "a-b",
        "a.b",
        "a_b_2",
        "class",
        "class-",
    ]
    .iter()
    .map(|name| tool(name))
    .collect();
    let functions = python_functions(&listed);
    let distinct: HashSet<&String> = functions.iter().collect();
    assert_eq!(distinct.len(), functions.len(), "{functions:?}");
    for function in &functions {
        assert_eq!(identifier(function), *function, "{functions:?}");
        assert!(function.len() <= MAX_IDENTIFIER_CHARS, "{function}");
    }
    let notes = vec![None; listed.len()];
    let stub = python_module_stub_named("svc", &listed, &functions, &[], &notes, None)
        .expect("every claimed name is taken as it is");
    let defined = defined(&stub.text);
    for function in &functions {
        assert!(defined.contains(function), "{function}: {defined:?}");
    }
}

#[test]
fn typ_001_an_identifier_is_its_own_identifier() {
    for name in [
        "x".repeat(200),
        format!("1{}", "y".repeat(80)),
        "9".repeat(64),
        "from".to_owned(),
        String::new(),
        "-".repeat(70),
    ] {
        let once = identifier(&name);
        assert_eq!(identifier(&once), once, "{name:?}");
        assert!(once.len() <= MAX_IDENTIFIER_CHARS, "{once}");
    }
}

#[test]
fn dis_002_a_catalog_leaves_out_a_tool_whose_given_name_is_refused() {
    let catalog = Catalog::named(vec![
        (
            "svc".to_owned(),
            tool("get-issue"),
            None,
            "get_issue".to_owned(),
        ),
        (
            "svc".to_owned(),
            tool("list-issues"),
            None,
            "list-issues".to_owned(),
        ),
        (
            "svc".to_owned(),
            tool("close"),
            None,
            "get_issue".to_owned(),
        ),
        ("svc".to_owned(), tool("any"), None, "Any".to_owned()),
        (
            "web".to_owned(),
            tool("get_issue"),
            None,
            "get_issue".to_owned(),
        ),
    ]);
    let shown = catalog.describe(
        &[
            "svc.get-issue",
            "svc.list-issues",
            "svc.close",
            "svc.any",
            "web.get_issue",
        ],
        Detail::Name,
    );
    assert_eq!(shown, "svc.get-issue\nweb.get_issue\n");
    assert!(catalog.get_tool("svc.list-issues").is_none());
    assert_eq!(
        catalog
            .named_tool("svc.get-issue")
            .map(|(_, _, function)| function),
        Some("get_issue")
    );
    let stub = catalog.get_tool("svc.get-issue").expect("a stub");
    assert!(stub.contains("def get_issue("), "{stub}");
}
