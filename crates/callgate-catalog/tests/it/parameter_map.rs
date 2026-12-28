//! TYP-001 (#399, criterion 5): the map from a stub's parameter names back
//! to the tool's property names.
//!
//! - It is the generator's own table: `python_module_stub` writes the stub
//!   and gives, for each tool, its function's name in the stub with the name
//!   each parameter has in the stub and the property it is, from the one
//!   walk that wrote it. No second implementation of the renaming, and no
//!   pairing of a table with its function by position (item 1 of the review
//!   of `ca192107` on #401).
//! - It is one to one, and the stub's parameters are exactly its names.
//! - Mapping a call's keywords with it (`map_keywords`) gives the properties
//!   the script meant: a stub name becomes its property, any other keyword
//!   stays as written, and two keywords that land on one property are
//!   refused, naming that property.

use std::collections::{BTreeMap, BTreeSet};

use callgate_catalog::python_module_stub;
use callgate_proto::python::{identifier, map_keywords};
use proptest::prelude::*;
use ruff_python_ast::Stmt;
use serde_json::{Map, Value, json};

use crate::stubs::Stub;

fn send(properties: &[String], required: &[String]) -> rmcp::model::Tool {
    let properties: Map<String, Value> = properties
        .iter()
        .map(|name| (name.clone(), json!({"type": "string"})))
        .collect();
    serde_json::from_value(json!({
        "name": "send",
        "inputSchema": {"type": "object", "properties": properties, "required": required}
    }))
    .expect("a valid tool")
}

/// The keyword-only parameters of the stub's one function.
fn parameters_of(source: &str) -> Vec<String> {
    let stub = Stub::of(source.to_owned());
    let functions: Vec<_> = stub
        .module
        .body
        .iter()
        .filter_map(|stmt| match stmt {
            Stmt::FunctionDef(function) => Some(function),
            _ => None,
        })
        .collect();
    assert_eq!(functions.len(), 1, "{source}");
    functions[0]
        .parameters
        .kwonlyargs
        .iter()
        .map(|parameter| parameter.parameter.name.to_string())
        .collect()
}

#[test]
fn typ_001_the_stub_says_which_property_each_renamed_parameter_is() {
    let properties = ["from", "pull-request", "pull_request", "to", "class", "1x"]
        .map(str::to_owned)
        .to_vec();
    let stub = python_module_stub("svc", &[send(&properties, &[])], &[], None);
    assert_eq!(stub.parameters.len(), 1);
    assert_eq!(
        stub.parameters[0].0, "send",
        "the function's name in the stub"
    );
    let table: BTreeMap<String, String> = stub.parameters[0].1.iter().cloned().collect();
    assert_eq!(
        table,
        BTreeMap::from(
            [
                ("from_", "from"),
                ("pull_request", "pull_request"),
                ("pull_request_2", "pull-request"),
                ("to", "to"),
                ("class_", "class"),
                ("_1x", "1x"),
            ]
            .map(|(name, property)| (name.to_owned(), property.to_owned()))
        )
    );
    let mut shown = parameters_of(&stub.text);
    shown.sort();
    assert_eq!(
        shown,
        table.keys().cloned().collect::<Vec<_>>(),
        "{}",
        stub.text
    );
}

#[test]
fn typ_001_a_stub_with_no_parameters_maps_nothing() {
    // A tool with no parameters maps no keyword: each stays as written.
    let tool: rmcp::model::Tool =
        serde_json::from_value(json!({"name": "send", "inputSchema": {"type": "object"}}))
            .expect("a valid tool");
    let stub = python_module_stub("svc", &[tool], &[], None);
    assert_eq!(stub.parameters, [("send".to_owned(), Vec::new())]);
    let arguments: Map<String, Value> = [("from_".to_owned(), json!(1))].into_iter().collect();
    assert_eq!(
        map_keywords(&stub.parameters[0].1, arguments.clone()),
        Ok(arguments)
    );
}

#[test]
fn typ_001_two_keywords_on_one_property_are_refused() {
    let table = vec![("from_".to_owned(), "from".to_owned())];
    let arguments: Map<String, Value> = [
        ("from_".to_owned(), json!("a")),
        ("from".to_owned(), json!("b")),
    ]
    .into_iter()
    .collect();
    assert_eq!(map_keywords(&table, arguments), Err("from".to_owned()));
}

/// A property name: Python keywords, names that are not identifiers, names
/// that collide once mapped, `_2` suffixes, and any text.
fn property() -> impl Strategy<Value = String> {
    prop_oneof![
        prop::sample::select(vec![
            "from",
            "class",
            "def",
            "None",
            "True",
            "lambda",
            "__debug__",
            "a-b",
            "a_b",
            "a_b_2",
            "pull-request",
            "pull_request",
            "1x",
            "_1x",
            "x y",
            "ключ",
            "a.b",
            "",
        ])
        .prop_map(str::to_owned),
        "[a-z_\\-0-9]{1,5}",
        "\\PC{0,6}",
    ]
}

/// A keyword a script may pass: a stub name or a property of the table (by
/// position), or any text.
#[derive(Debug, Clone)]
enum Keyword {
    Name(usize),
    Property(usize),
    Other(String),
}

fn keyword() -> impl Strategy<Value = Keyword> {
    prop_oneof![
        any::<usize>().prop_map(Keyword::Name),
        any::<usize>().prop_map(Keyword::Property),
        property().prop_map(Keyword::Other),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn typ_001_the_parameter_map_is_the_stubs_own_and_one_to_one(
        properties in prop::collection::btree_set(property(), 0..10),
        required in any::<u16>(),
        keywords in prop::collection::vec((keyword(), any::<u8>()), 0..8),
    ) {
        let properties: Vec<String> = properties.into_iter().collect();
        let required: Vec<String> = properties
            .iter()
            .enumerate()
            .filter(|(i, _)| required & (1 << (i % 16)) != 0)
            .map(|(_, name)| name.clone())
            .collect();
        let stub = python_module_stub("svc", &[send(&properties, &required)], &[], None);
        prop_assert_eq!(stub.parameters.len(), 1);
        prop_assert_eq!(&stub.parameters[0].0, "send");
        let table = &stub.parameters[0].1;

        // One to one, every property once, and each name an identifier.
        let names: BTreeSet<&String> = table.iter().map(|(name, _)| name).collect();
        let mapped: BTreeSet<&String> = table.iter().map(|(_, property)| property).collect();
        prop_assert_eq!(names.len(), table.len(), "a name twice: {:?}", table);
        prop_assert_eq!(mapped.len(), table.len(), "a property twice: {:?}", table);
        prop_assert_eq!(mapped, properties.iter().collect::<BTreeSet<_>>());
        for (name, _) in table {
            prop_assert_eq!(&identifier(name), name, "not an identifier: {:?}", table);
        }
        // The stub's parameters are exactly the table's names, in its order.
        prop_assert_eq!(
            parameters_of(&stub.text),
            table.iter().map(|(name, _)| name.clone()).collect::<Vec<_>>(),
            "{}", stub.text
        );

        // A call's keywords, mapped: what the script meant, or refused.
        let mut arguments = Map::new();
        for (keyword, value) in &keywords {
            let key = match keyword {
                Keyword::Name(i) if !table.is_empty() => table[i % table.len()].0.clone(),
                Keyword::Property(i) if !table.is_empty() => table[i % table.len()].1.clone(),
                Keyword::Name(_) | Keyword::Property(_) => continue,
                Keyword::Other(text) => text.clone(),
            };
            arguments.insert(key, json!(value));
        }
        let by_name: BTreeMap<&str, &str> =
            table.iter().map(|(name, property)| (name.as_str(), property.as_str())).collect();
        let mut meant: BTreeMap<String, Vec<&Value>> = BTreeMap::new();
        for (key, value) in &arguments {
            let target = by_name.get(key.as_str()).copied().unwrap_or(key.as_str());
            meant.entry(target.to_owned()).or_default().push(value);
        }
        let twice: Vec<&String> = meant.iter().filter(|(_, v)| v.len() > 1).map(|(k, _)| k).collect();
        match map_keywords(table, arguments.clone()) {
            Ok(call) => {
                prop_assert!(twice.is_empty(), "{:?} landed twice, not refused: {:?}", twice, arguments);
                let expected: Map<String, Value> = meant
                    .into_iter()
                    .map(|(key, values)| (key, values[0].clone()))
                    .collect();
                prop_assert_eq!(call, expected);
            }
            Err(property) => {
                prop_assert!(twice.contains(&&property), "refused {:?}, which landed once: {:?}", property, arguments);
            }
        }
    }
}

#[test]
fn typ_001_each_table_names_its_function_as_the_stub_does() {
    // Item 1 of the review of `ca192107` on #401: tools whose names the stub
    // renames, and one whose name collides once renamed, each paired with
    // the `def` the stub writes for it.
    let tool = |name: &str, property: &str| -> rmcp::model::Tool {
        serde_json::from_value(json!({
            "name": name,
            "inputSchema": {"type": "object", "properties": {property: {"type": "string"}}}
        }))
        .expect("a valid tool")
    };
    let tools = [
        tool("get-issue", "from"),
        tool("get_issue", "class"),
        tool("lambda", "if"),
    ];
    let stub = python_module_stub("svc", &tools, &[], None);
    let names: Vec<&str> = stub
        .parameters
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();
    let module = Stub::of(stub.text.clone());
    let defs: Vec<String> = module
        .module
        .body
        .iter()
        .filter_map(|stmt| match stmt {
            Stmt::FunctionDef(function) => Some(function.name.to_string()),
            _ => None,
        })
        .collect();
    assert_eq!(names, defs, "{}", stub.text);
    let properties: Vec<&str> = stub
        .parameters
        .iter()
        .map(|(_, table)| table[0].1.as_str())
        .collect();
    assert_eq!(properties, ["from", "class", "if"]);
}
