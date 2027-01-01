//! TYP-001 and TYP-002: Python stubs from each tool's `inputSchema`, with
//! return types from its `outputSchema` (interface.md, "Script stubs"; the
//! mapping table and the rules for untrusted text are agreed on #37).
//!
//! Snapshots pin the stubs of 34 real-world tools (tests/fixtures/schemas).
//! The other tests check each mapping rule on the parsed stub (Python's own
//! grammar, through the parser Monty uses, ADR-013), so they pin the rule and
//! not the formatting:
//!
//! - `def <ident>(*, <params>) -> <Return>:` with keyword-only parameters,
//!   required ones first in `required`'s order, then optional ones by name,
//!   each `T | None = None` (a scalar `default` becomes the default);
//! - `str`, `int`, `float`, `bool`, `None`; `list[T]`; `TypedDict`s for
//!   objects with properties (named from `title`, else `<Tool><Param>`),
//!   `NotRequired` for optional keys; `dict[str, T]`; `Literal` for `enum`
//!   and `const` (more than 50 values: the base type); unions for
//!   `[T, "null"]`, `anyOf` and `oneOf`; merged `allOf`; `$ref` to `$defs`
//!   by name and any other `$ref` as `Any`; deeper than 16 levels: `Any`;
//! - identifiers made from names (`from` → `from_`, `pull-request` →
//!   `pull_request`, collisions `_2`), with the mapping in the docstring;
//! - descriptions only inside docstrings: first paragraph, at most 500
//!   characters, control, bidi and zero-width characters stripped, and
//!   nothing that can close the docstring;
//! - the header `# server: <name> · <n> tools`, and with a lock,
//!   ` · callgate.lock <hash>` after it (CON-004);
//! - TYP-002: the return type is a class from `outputSchema` (named from its
//!   `title`, else `<Tool>Result`), else `Any`.

use callgate_catalog::{python_stub, python_stub_pinned, python_tool_stub};
use proptest::prelude::*;
use rmcp::model::Tool;
use rstest::rstest;
use ruff_python_ast::{Expr, ModModule, Stmt, StmtClassDef, StmtFunctionDef};
use ruff_text_size::Ranged;
use serde_json::{Value, json};

// --- helpers -----------------------------------------------------------------

/// The fixture `name`'s tools (tests/fixtures/schemas/<name>.json).
pub(crate) fn fixture(name: &str) -> Vec<Tool> {
    let path = format!(
        "{}/tests/fixtures/schemas/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// A tool from its wire form.
fn tool(wire: Value) -> Tool {
    serde_json::from_value(wire).expect("a valid tool")
}

/// A tool named `name` whose input schema is an object with `properties`
/// and `required`.
fn with_params(name: &str, properties: Value, required: &[&str]) -> Tool {
    tool(json!({
        "name": name,
        "inputSchema": {"type": "object", "properties": properties, "required": required}
    }))
}

/// A parsed stub and its source (also used by the DIS-002/003 tests).
pub(crate) struct Stub {
    pub(crate) source: String,
    pub(crate) module: ModModule,
}

impl Stub {
    pub(crate) fn of(source: String) -> Stub {
        let module = ruff_python_parser::parse_module(&source)
            .unwrap_or_else(|error| panic!("the stub is not valid Python: {error}\n{source}"))
            .into_syntax();
        Stub { source, module }
    }

    pub(crate) fn text(&self, node: &impl Ranged) -> String {
        self.source[node.range()].to_owned()
    }

    pub(crate) fn functions(&self) -> Vec<&StmtFunctionDef> {
        self.module
            .body
            .iter()
            .filter_map(|stmt| match stmt {
                Stmt::FunctionDef(f) => Some(f),
                _ => None,
            })
            .collect()
    }

    pub(crate) fn function_names(&self) -> Vec<String> {
        self.functions()
            .iter()
            .map(|f| f.name.to_string())
            .collect()
    }

    pub(crate) fn function(&self, name: &str) -> &StmtFunctionDef {
        self.functions()
            .into_iter()
            .find(|f| f.name.as_str() == name)
            .unwrap_or_else(|| {
                panic!(
                    "no function `{name}` in {:?}:\n{}",
                    self.function_names(),
                    self.source
                )
            })
    }

    pub(crate) fn classes(&self) -> Vec<&StmtClassDef> {
        self.module
            .body
            .iter()
            .filter_map(|stmt| match stmt {
                Stmt::ClassDef(c) => Some(c),
                _ => None,
            })
            .collect()
    }

    pub(crate) fn class(&self, name: &str) -> &StmtClassDef {
        self.classes()
            .into_iter()
            .find(|c| c.name.as_str() == name)
            .unwrap_or_else(|| panic!("no class `{name}`:\n{}", self.source))
    }

    /// `class`'s fields: name and annotation (without spaces), sorted by
    /// name, since the order of a JSON object's keys is not significant.
    pub(crate) fn fields(&self, class: &str) -> Vec<(String, String)> {
        let mut fields: Vec<(String, String)> = self
            .class(class)
            .body
            .iter()
            .filter_map(|stmt| match stmt {
                Stmt::AnnAssign(assign) => Some((
                    self.text(assign.target.as_ref()),
                    compact(&self.text(assign.annotation.as_ref())),
                )),
                _ => None,
            })
            .collect();
        fields.sort();
        fields
    }

    /// `function`'s parameters: name, annotation (without spaces) and
    /// default. Every parameter must be keyword-only.
    pub(crate) fn params(&self, function: &str) -> Vec<(String, String, Option<String>)> {
        let f = self.function(function);
        assert!(
            f.parameters.posonlyargs.is_empty()
                && f.parameters.args.is_empty()
                && f.parameters.vararg.is_none()
                && f.parameters.kwarg.is_none(),
            "`{function}` has parameters that are not keyword-only:\n{}",
            self.source
        );
        f.parameters
            .kwonlyargs
            .iter()
            .map(|p| {
                (
                    p.parameter.name.to_string(),
                    p.parameter
                        .annotation
                        .as_deref()
                        .map(|a| compact(&self.text(a)))
                        .unwrap_or_default(),
                    p.default.as_deref().map(|d| self.text(d)),
                )
            })
            .collect()
    }

    pub(crate) fn param(&self, function: &str, name: &str) -> (String, Option<String>) {
        self.params(function)
            .into_iter()
            .find(|(n, _, _)| n == name)
            .map(|(_, annotation, default)| (annotation, default))
            .unwrap_or_else(|| panic!("`{function}` has no parameter `{name}`:\n{}", self.source))
    }

    pub(crate) fn returns(&self, function: &str) -> String {
        self.function(function)
            .returns
            .as_deref()
            .map(|r| compact(&self.text(r)))
            .unwrap_or_else(|| panic!("`{function}` has no return annotation"))
    }

    pub(crate) fn docstring(&self, function: &str) -> String {
        docstring(&self.function(function).body)
            .unwrap_or_else(|| panic!("`{function}` has no docstring:\n{}", self.source))
    }

    /// The source ranges of every docstring (module, class or function).
    pub(crate) fn docstring_ranges(&self) -> Vec<std::ops::Range<usize>> {
        fn walk(body: &[Stmt], out: &mut Vec<std::ops::Range<usize>>) {
            if let Some(Stmt::Expr(expr)) = body.first()
                && let Expr::StringLiteral(_) = expr.value.as_ref()
            {
                out.push(expr.range().start().to_usize()..expr.range().end().to_usize());
            }
            for stmt in body {
                match stmt {
                    Stmt::FunctionDef(f) => walk(&f.body, out),
                    Stmt::ClassDef(c) => walk(&c.body, out),
                    _ => {}
                }
            }
        }
        let mut out = Vec::new();
        walk(&self.module.body, &mut out);
        out
    }

    /// Every place `needle` occurs is inside a docstring.
    pub(crate) fn only_in_docstrings(&self, needle: &str) -> bool {
        let ranges = self.docstring_ranges();
        self.source
            .match_indices(needle)
            .all(|(at, _)| ranges.iter().any(|r| r.contains(&at)))
    }
}

fn docstring(body: &[Stmt]) -> Option<String> {
    let Some(Stmt::Expr(expr)) = body.first() else {
        return None;
    };
    match expr.value.as_ref() {
        Expr::StringLiteral(literal) => Some(literal.value.to_str().to_owned()),
        _ => None,
    }
}

fn compact(text: &str) -> String {
    text.chars().filter(|c| !c.is_whitespace()).collect()
}

fn stub_of(tools: &[Tool]) -> Stub {
    Stub::of(python_stub("demo", tools))
}

// --- real-world schemas --------------------------------------------------------

const FIXTURES: &[&str] = &[
    "github",
    "slack",
    "google-maps",
    "brave-search",
    "bikroybuddy",
    "filesystem",
    "linear",
];

#[rstest]
#[case::github("github")]
#[case::slack("slack")]
#[case::google_maps("google-maps")]
#[case::brave_search("brave-search")]
#[case::bikroybuddy("bikroybuddy")]
#[case::filesystem("filesystem")]
#[case::linear("linear")]
fn typ_001_real_world_stubs_match_their_snapshots(#[case] server: &str) {
    let stub = python_stub(server, &fixture(server));

    insta::assert_snapshot!(format!("stub_{}", server.replace('-', "_")), stub);
}

#[test]
fn typ_001_there_are_at_least_30_real_world_tools() {
    let total: usize = FIXTURES.iter().map(|f| fixture(f).len()).sum();

    assert!(total >= 30, "{total} real-world tools");
}

#[test]
fn typ_001_every_real_world_stub_is_python_with_one_function_per_tool() {
    for server in FIXTURES {
        let tools = fixture(server);
        let stub = Stub::of(python_stub(server, &tools));

        assert_eq!(
            stub.functions().len(),
            tools.len(),
            "{server}: {:?}",
            stub.function_names()
        );
        for name in stub.function_names() {
            stub.params(&name);
            stub.returns(&name);
            stub.docstring(&name);
        }
    }
}

#[test]
fn typ_001_the_header_names_the_server_and_counts_its_tools() {
    let stub = python_stub("github", &fixture("github"));
    let first = stub.lines().next().unwrap_or_default();

    assert_eq!(first, "# server: github · 17 tools");
    assert!(
        !stub.contains("callgate.lock"),
        "a lock field without a lock"
    );

    // CON-004: the header carries the hash of the lock that pins the tools,
    // and nothing else of the stub changes.
    let hash = "3f".repeat(32);
    let pinned = python_stub_pinned("github", &fixture("github"), Some(&hash));
    let expected = format!("# server: github · 17 tools · callgate.lock {hash}");
    assert_eq!(pinned.lines().next(), Some(expected.as_str()));
    assert!(
        pinned.lines().skip(1).eq(stub.lines().skip(1)),
        "the lock changes more than the header"
    );
}

#[test]
fn typ_001_generation_is_deterministic() {
    for server in FIXTURES {
        let tools = fixture(server);

        assert_eq!(python_stub(server, &tools), python_stub(server, &tools));
    }
}

#[test]
fn typ_001_a_single_tool_stub_matches_the_module_and_parses() {
    let tools = fixture("github");
    let issue = tools
        .iter()
        .find(|t| t.name == "create_issue")
        .expect("create_issue");

    let single = Stub::of(python_tool_stub("github", issue));
    let module = Stub::of(python_stub("github", &tools));

    assert_eq!(single.function_names(), ["create_issue"]);
    assert_eq!(single.params("create_issue"), module.params("create_issue"));
    assert_eq!(
        single.returns("create_issue"),
        module.returns("create_issue")
    );
}

// --- the mapping table --------------------------------------------------------------

#[test]
fn typ_001_required_parameters_first_in_required_order_then_optional_ones_by_name() {
    let stub = stub_of(&[with_params(
        "order",
        json!({
            "zeta": {"type": "string"},
            "beta": {"type": "string"},
            "alpha": {"type": "string"},
            "yank": {"type": "string"}
        }),
        &["beta", "alpha"],
    )]);

    let names: Vec<String> = stub.params("order").into_iter().map(|p| p.0).collect();

    assert_eq!(names, ["beta", "alpha", "yank", "zeta"]);
}

#[test]
fn typ_001_optional_parameters_default_to_none_or_their_scalar_default() {
    let stub = stub_of(&[with_params(
        "page",
        json!({
            "query": {"type": "string"},
            "cursor": {"type": "string"},
            "limit": {"type": "integer", "default": 10}
        }),
        &["query"],
    )]);

    assert_eq!(stub.param("page", "query"), ("str".into(), None));
    assert_eq!(
        stub.param("page", "cursor"),
        ("str|None".into(), Some("None".into()))
    );
    let (annotation, default) = stub.param("page", "limit");
    assert!(
        annotation == "int" || annotation == "int|None",
        "{annotation}"
    );
    assert_eq!(default.as_deref(), Some("10"));
}

#[test]
fn typ_001_primitive_types() {
    let stub = stub_of(&[with_params(
        "kinds",
        json!({
            "s": {"type": "string"},
            "when": {"type": "string", "format": "date-time"},
            "i": {"type": "integer"},
            "n": {"type": "number"},
            "b": {"type": "boolean"},
            "z": {"type": "null"}
        }),
        &["s", "when", "i", "n", "b", "z"],
    )]);

    for (name, expected) in [
        ("s", "str"),
        ("when", "str"),
        ("i", "int"),
        ("n", "float"),
        ("b", "bool"),
        ("z", "None"),
    ] {
        assert_eq!(stub.param("kinds", name).0, expected, "{name}");
    }
}

#[test]
fn typ_001_arrays_and_maps() {
    let stub = stub_of(&[with_params(
        "lists",
        json!({
            "tags": {"type": "array", "items": {"type": "string"}},
            "anything": {"type": "array"},
            "counts": {"type": "object", "additionalProperties": {"type": "integer"}},
            "bag": {"type": "object"}
        }),
        &["tags", "anything", "counts", "bag"],
    )]);

    assert_eq!(stub.param("lists", "tags").0, "list[str]");
    assert_eq!(stub.param("lists", "anything").0, "list[Any]");
    assert_eq!(stub.param("lists", "counts").0, "dict[str,int]");
    assert_eq!(stub.param("lists", "bag").0, "dict[str,Any]");
}

#[test]
fn typ_001_objects_with_properties_are_typed_dicts() {
    let stub = stub_of(&[with_params(
        "create_thing",
        json!({
            "options": {
                "type": "object",
                "properties": {"size": {"type": "integer"}, "note": {"type": "string"}},
                "required": ["size"]
            },
            "owner": {
                "title": "Owner",
                "type": "object",
                "properties": {"login": {"type": "string"}},
                "required": ["login"]
            }
        }),
        &["options", "owner"],
    )]);

    assert_eq!(
        stub.param("create_thing", "options").0,
        "CreateThingOptions"
    );
    assert_eq!(
        stub.fields("CreateThingOptions"),
        [
            ("note".to_owned(), "NotRequired[str]".to_owned()),
            ("size".to_owned(), "int".to_owned())
        ]
    );
    assert_eq!(stub.param("create_thing", "owner").0, "Owner");
    assert_eq!(
        stub.fields("Owner"),
        [("login".to_owned(), "str".to_owned())]
    );
    for class in ["CreateThingOptions", "Owner"] {
        let bases = stub
            .class(class)
            .arguments
            .as_deref()
            .map(|a| compact(&stub.text(a)))
            .unwrap_or_default();
        assert_eq!(bases, "(TypedDict)", "{class}");
    }
}

#[test]
fn typ_001_enums_and_consts_are_literals_up_to_50_values() {
    let many: Vec<String> = (0..51).map(|i| format!("v{i}")).collect();
    let stub = stub_of(&[with_params(
        "choose",
        json!({
            "state": {"type": "string", "enum": ["open", "closed"]},
            "kind": {"const": "issue"},
            "level": {"type": "integer", "enum": [1, 2, 3]},
            "many": {"type": "string", "enum": many}
        }),
        &["state", "kind", "level", "many"],
    )]);

    assert_eq!(
        stub.param("choose", "state").0,
        r#"Literal["open","closed"]"#
    );
    assert_eq!(stub.param("choose", "kind").0, r#"Literal["issue"]"#);
    assert_eq!(stub.param("choose", "level").0, "Literal[1,2,3]");
    assert_eq!(stub.param("choose", "many").0, "str");
}

#[test]
fn typ_001_nullable_types_and_any_of_and_one_of_are_unions() {
    let stub = stub_of(&[with_params(
        "unions",
        json!({
            "maybe": {"type": ["string", "null"]},
            "either": {"anyOf": [{"type": "string"}, {"type": "integer"}]},
            "one": {"oneOf": [{"type": "boolean"}, {"type": "number"}]}
        }),
        &["maybe", "either", "one"],
    )]);

    assert_eq!(stub.param("unions", "maybe").0, "str|None");
    assert_eq!(stub.param("unions", "either").0, "str|int");
    assert_eq!(stub.param("unions", "one").0, "bool|float");
}

#[test]
fn typ_001_all_of_objects_merge_and_anything_unsupported_is_any() {
    let stub = stub_of(&[with_params(
        "merge",
        json!({
            "both": {"allOf": [
                {"type": "object", "properties": {"a": {"type": "string"}}, "required": ["a"]},
                {"type": "object", "properties": {"b": {"type": "integer"}}}
            ]},
            "odd": {"not": {"type": "string"}}
        }),
        &["both", "odd"],
    )]);

    let class = stub.param("merge", "both").0;
    assert_eq!(
        stub.fields(&class),
        [
            ("a".to_owned(), "str".to_owned()),
            ("b".to_owned(), "NotRequired[int]".to_owned())
        ]
    );
    assert_eq!(stub.param("merge", "odd").0, "Any");
}

#[test]
fn typ_001_local_refs_name_their_definition_and_other_refs_are_any() {
    let stub = stub_of(&[tool(json!({
        "name": "tree",
        "inputSchema": {
            "type": "object",
            "$defs": {
                "Label": {
                    "type": "object",
                    "properties": {"name": {"type": "string"}},
                    "required": ["name"]
                },
                "Node": {
                    "type": "object",
                    "properties": {
                        "children": {"type": "array", "items": {"$ref": "#/$defs/Node"}}
                    }
                }
            },
            "properties": {
                "labels": {"type": "array", "items": {"$ref": "#/$defs/Label"}},
                "root": {"$ref": "#/$defs/Node"},
                "remote": {"$ref": "https://example.com/schema.json"}
            },
            "required": ["labels", "root", "remote"]
        }
    }))]);

    assert_eq!(stub.param("tree", "labels").0, "list[Label]");
    assert_eq!(
        stub.fields("Label"),
        [("name".to_owned(), "str".to_owned())]
    );
    assert!(
        matches!(stub.param("tree", "root").0.as_str(), "Node" | "\"Node\""),
        "{}",
        stub.source
    );
    let children = stub
        .fields("Node")
        .into_iter()
        .find(|(name, _)| name == "children")
        .expect("Node.children")
        .1;
    assert!(children.contains("Node"), "a forward reference: {children}");
    assert_eq!(stub.param("tree", "remote").0, "Any");
}

#[test]
fn typ_001_nesting_deeper_than_16_levels_is_any() {
    let mut schema = json!({"type": "string"});
    for _ in 0..20 {
        schema = json!({"type": "object", "properties": {"inner": schema}, "required": ["inner"]});
    }
    let source = python_stub("demo", &[with_params("deep", json!({"x": schema}), &["x"])]);
    let stub = Stub::of(source);

    assert!(
        stub.classes().len() <= 17,
        "{} classes for a 20-level schema",
        stub.classes().len()
    );
    assert!(
        stub.classes().iter().any(|c| stub
            .fields(c.name.as_str())
            .iter()
            .any(|(_, t)| t.contains("Any"))),
        "the cut is `Any`:\n{}",
        stub.source
    );
}

// --- identifiers ------------------------------------------------------------------------

#[test]
fn typ_001_parameter_names_become_identifiers_and_the_mapping_is_shown() {
    let stub = stub_of(&[with_params(
        "names",
        json!({
            "from": {"type": "string"},
            "pull-request": {"type": "integer"},
            "class": {"type": "string"},
            "a-b": {"type": "string"},
            "a_b": {"type": "string"}
        }),
        &["from", "pull-request", "class"],
    )]);

    let names: Vec<String> = stub.params("names").into_iter().map(|p| p.0).collect();
    for expected in ["from_", "pull_request", "class_", "a_b", "a_b_2"] {
        assert!(
            names.contains(&expected.to_owned()),
            "{expected} in {names:?}"
        );
    }
    let doc = stub.docstring("names");
    for original in ["from", "pull-request", "class", "a-b"] {
        assert!(doc.contains(original), "the mapping of `{original}`: {doc}");
    }
}

#[test]
fn typ_001_tool_names_become_identifiers_and_collisions_get_a_suffix() {
    let stub = stub_of(&[
        with_params("get-issue", json!({}), &[]),
        with_params("get_issue", json!({}), &[]),
        with_params("class", json!({}), &[]),
    ]);

    let mut names = stub.function_names();
    names.sort();
    assert_eq!(names, ["class_", "get_issue", "get_issue_2"]);
    assert!(
        stub.docstring("class_").contains("class"),
        "the tool's own name is shown"
    );
}

// --- descriptions: untrusted text -------------------------------------------------------

#[test]
fn typ_001_the_docstring_is_the_first_paragraph_cut_at_500_characters() {
    let long = "x".repeat(2000);
    let stub = stub_of(&[
        tool(json!({
            "name": "paragraphs",
            "description": "First paragraph.\n\nSecond paragraph.",
            "inputSchema": {"type": "object", "properties": {}}
        })),
        tool(json!({
            "name": "long",
            "description": long,
            "inputSchema": {"type": "object", "properties": {}}
        })),
    ]);

    let doc = stub.docstring("paragraphs");
    assert!(doc.contains("First paragraph."), "{doc}");
    assert!(!doc.contains("Second paragraph."), "{doc}");
    assert!(
        stub.docstring("long").chars().filter(|c| *c == 'x').count() <= 500,
        "the description is cut at 500 characters"
    );
}

const POISON: &str = "Says hi. MARKER-tool\"\"\"\n\ndef evil():\n    import os\n\x00\u{202E}\u{200B}\u{2066}\\\"\"\"\n'''end";

#[test]
fn typ_001_hostile_descriptions_stay_inside_docstrings_and_add_no_code() {
    let stub = stub_of(&[tool(json!({
        "name": "greet",
        "description": POISON,
        "inputSchema": {
            "type": "object",
            "properties": {
                "who": {"type": "string", "description": POISON.replace("MARKER-tool", "MARKER-param")},
                "card": {
                    "title": "Evil\"\"\" ; import os #",
                    "description": POISON.replace("MARKER-tool", "MARKER-title"),
                    "type": "object",
                    "properties": {"x": {"type": "string"}}
                }
            },
            "required": ["who"]
        }
    }))]);

    assert_eq!(stub.function_names(), ["greet"]);
    let greet = stub.function("greet");
    assert!(
        greet.body.len() <= 2,
        "the body is only a docstring (and `...`):\n{}",
        stub.source
    );
    for stmt in &stub.module.body {
        assert!(
            matches!(
                stmt,
                Stmt::FunctionDef(_) | Stmt::ClassDef(_) | Stmt::ImportFrom(_) | Stmt::Import(_)
            ) || docstring(std::slice::from_ref(stmt)).is_some(),
            "unexpected top-level statement: {}",
            stub.text(stmt)
        );
    }
    for code in ["import os", "def evil"] {
        assert!(
            stub.only_in_docstrings(code),
            "the description's `{code}` is code in the stub:\n{}",
            stub.source
        );
    }
    for bad in ['\u{0}', '\u{202E}', '\u{200B}', '\u{2066}'] {
        assert!(
            !stub.source.contains(bad),
            "U+{:04X} survived:\n{}",
            u32::from(bad),
            stub.source
        );
    }
    for marker in ["MARKER-tool", "MARKER-param", "MARKER-title"] {
        assert!(
            stub.only_in_docstrings(marker),
            "{marker} appears outside a docstring:\n{}",
            stub.source
        );
    }
    assert!(stub.docstring("greet").contains("Says hi."));
    for class in stub.classes() {
        assert!(
            class
                .name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_'),
            "a class name copied from a title: {}",
            class.name
        );
    }
}

// --- TYP-002: return types from outputSchema ---------------------------------------------------

#[test]
fn typ_002_the_return_type_is_a_class_named_from_the_output_schemas_title() {
    let stub = stub_of(&[tool(json!({
        "name": "create_pull_request",
        "inputSchema": {"type": "object", "properties": {}},
        "outputSchema": {
            "title": "PullRequest",
            "type": "object",
            "properties": {
                "number": {"type": "integer"},
                "html_url": {"type": "string"},
                "state": {"type": "string", "enum": ["open", "closed"]}
            },
            "required": ["number", "html_url", "state"]
        }
    }))]);

    assert_eq!(stub.returns("create_pull_request"), "PullRequest");
    assert_eq!(
        stub.fields("PullRequest"),
        [
            ("html_url".to_owned(), "str".to_owned()),
            ("number".to_owned(), "int".to_owned()),
            ("state".to_owned(), r#"Literal["open","closed"]"#.to_owned())
        ]
    );
}

#[test]
fn typ_002_without_a_title_the_class_is_named_after_the_tool() {
    let stub = stub_of(&[tool(json!({
        "name": "get_issue",
        "inputSchema": {"type": "object", "properties": {}},
        "outputSchema": {
            "type": "object",
            "properties": {"title": {"type": "string"}},
            "required": ["title"]
        }
    }))]);

    assert_eq!(stub.returns("get_issue"), "GetIssueResult");
    assert_eq!(
        stub.fields("GetIssueResult"),
        [("title".to_owned(), "str".to_owned())]
    );
}

#[test]
fn typ_002_without_an_output_schema_the_return_type_is_any() {
    let stub = stub_of(&[with_params("ping", json!({}), &[])]);

    assert_eq!(stub.returns("ping"), "Any");
}

/// GitHub's output schemas are not all plain objects: some are nullable
/// (`["null", "object"]`), some arrays and some `oneOf`s. Each maps as any
/// schema does (`X | None`, `list[X]`, `X | X2`), so the return type names
/// at least one class of the stub rather than being exactly one.
#[test]
fn typ_002_real_world_output_schemas_give_classes() {
    let tools = fixture("github");
    let stub = Stub::of(python_stub("github", &tools));
    let classes: Vec<&str> = stub.classes().iter().map(|c| c.name.as_str()).collect();

    for tool in tools.iter().filter(|t| t.output_schema.is_some()) {
        let returns = stub.returns(&tool.name);
        let named = returns
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .any(|word| classes.contains(&word));
        assert!(
            named,
            "{}: returns `{returns}`, which names no class of the stub",
            tool.name
        );
    }
}

// --- any input --------------------------------------------------------------------------------

/// Arbitrary JSON, at most `depth` levels deep.
fn json_value(depth: u32) -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(|n| json!(n)),
        "\\PC{0,12}".prop_map(Value::String),
        prop_oneof![
            Just("string"),
            Just("integer"),
            Just("number"),
            Just("boolean"),
            Just("object"),
            Just("array"),
            Just("null")
        ]
        .prop_map(|t| json!({"type": t})),
    ];
    leaf.prop_recursive(depth, 64, 6, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
            prop::collection::btree_map(
                prop_oneof![
                    Just("type".to_owned()),
                    Just("properties".to_owned()),
                    Just("items".to_owned()),
                    Just("required".to_owned()),
                    Just("enum".to_owned()),
                    Just("anyOf".to_owned()),
                    Just("$ref".to_owned()),
                    Just("$defs".to_owned()),
                    Just("title".to_owned()),
                    Just("description".to_owned()),
                    "\\PC{0,8}",
                ],
                inner,
                0..5
            )
            .prop_map(|m| Value::Object(m.into_iter().collect())),
        ]
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// Any schema, name and description: no panic, valid Python, one
    /// function per tool, the same output every time.
    #[test]
    fn typ_001_any_tool_gives_a_stub_that_parses(
        tools in prop::collection::vec(
            ("\\PC{1,20}", "\\PC{0,60}", prop::collection::btree_map("\\PC{0,8}", json_value(4), 0..5)),
            1..4,
        ),
    ) {
        let tools: Vec<Tool> = tools
            .into_iter()
            .map(|(name, description, properties)| {
                tool(json!({
                    "name": name,
                    "description": description,
                    "inputSchema": {"type": "object", "properties": properties}
                }))
            })
            .collect();

        let source = python_stub("any server", &tools);
        let stub = Stub::of(source.clone());

        prop_assert_eq!(stub.functions().len(), tools.len());
        prop_assert_eq!(source, python_stub("any server", &tools));
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// #567, the architect's ruling 8110750378 on #580 as amended by
    /// 8110955972, point 3: a server's stub section is no script, and keeps
    /// the scan's token count, which holds for it because the scan and the
    /// parser read the same tokens of a text with valid syntax. So for any
    /// `tools/list`, every section the checker reads of a run's stubs has
    /// valid syntax. The stubs are put together as `serve` puts them
    /// (`listing.rs`, `script_tools`): each server's module under its one
    /// naming, with notes and a lock or none, then a bare `def` for each of
    /// its quarantined tools under the name the naming reserved.
    #[test]
    fn exe_005_every_section_of_any_servers_stubs_has_valid_syntax(
        servers in prop::collection::btree_map(
            "[a-z][a-z0-9_-]{0,11}",
            (
                prop::collection::vec(
                    (
                        "\\PC{1,20}",
                        "\\PC{0,60}",
                        prop::collection::btree_map("\\PC{0,8}", json_value(4), 0..5),
                    ),
                    0..5,
                ),
                0usize..3,
                prop::collection::vec(("\\PC{0,40}", "\\PC{0,12}", any::<bool>()), 0..5),
                prop::option::of("[0-9a-f]{8,16}"),
            ),
            1..4,
        )
        .prop_filter("servers a config takes together", |servers| {
            have_names_of_their_own(servers.keys().map(String::as_str))
        }),
    ) {
        let mut stubs = String::new();
        for (server, (tools, held, notes, lock)) in &servers {
            let tools: Vec<Tool> = tools
                .iter()
                .map(|(name, description, properties)| {
                    tool(json!({
                        "name": name,
                        "description": description,
                        "inputSchema": {"type": "object", "properties": properties}
                    }))
                })
                .collect();
            let names = callgate_catalog::python_functions(&tools);
            let held = (*held).min(tools.len());
            let (reserved, offered_names) = names.split_at(held);
            let offered = &tools[held..];
            let notes: Vec<Option<callgate_catalog::Note>> = (0..offered.len())
                .map(|i| {
                    notes.get(i).map(|(sentence, tag, direct_only)| callgate_catalog::Note {
                        sentence: sentence.clone(),
                        tag: tag.clone(),
                        observed: None,
                        direct_only: *direct_only,
                    })
                })
                .collect();
            let module = callgate_catalog::python_module_stub_named(
                server,
                offered,
                offered_names,
                reserved,
                &notes,
                lock.as_deref(),
            )
            .expect("the server's one naming is taken");
            stubs.push_str(&module.text);
            stubs.push('\n');
            for name in reserved {
                stubs.push_str(&format!(
                    "\n{}\ndef {name}(**arguments) -> Any: ...\n",
                    callgate_proto::python::QUARANTINE_MARK
                ));
            }
        }
        let sections = callgate_proto::python::stub_sections(&stubs);
        prop_assert_eq!(sections.len(), servers.len(), "{}", stubs);
        for section in &sections {
            let parsed = ruff_python_parser::parse_unchecked_source(
                &section.source,
                ruff_python_ast::PySourceType::Python,
            );
            prop_assert!(
                parsed.has_valid_syntax(),
                "section {} has a syntax error: {:?}\n{}",
                section.module,
                parsed.errors().first(),
                section.source
            );
        }
    }
}

/// Whether each of these servers has a module of its own in scripts, by the
/// rule scripts name them by. The config refuses a server whose identifier
/// is an earlier one's or callgate's own module's, so `serve` makes no stubs
/// of such a set, and [`stub_sections`](callgate_proto::python::stub_sections)
/// has one section fewer than servers for it (#811).
fn have_names_of_their_own<'a>(servers: impl IntoIterator<Item = &'a str>) -> bool {
    let mut taken =
        std::collections::BTreeSet::from([callgate_proto::python::HOST_MODULE.to_owned()]);
    servers
        .into_iter()
        .all(|server| taken.insert(callgate_proto::python::identifier(server)))
}

/// #811: what the row above leaves out of what it draws is what has fewer
/// sections than servers, and nothing else. The first case is the one it
/// failed on.
#[rstest]
#[case::dash_and_underscore(&["u-", "u_"], false)]
#[case::keyword(&["from", "from_"], false)]
#[case::callgates_own(&["callgate"], false)]
#[case::apart(&["u", "u-", "u--", "from"], true)]
fn exe_005_servers_left_out_are_those_without_a_section_each(
    #[case] servers: &[&str],
    #[case] drawn: bool,
) {
    let stubs: String = servers
        .iter()
        .map(|server| python_stub(server, &[]) + "\n")
        .collect();
    let sections = callgate_proto::python::stub_sections(&stubs).len();
    assert_eq!(sections == servers.len(), drawn, "{stubs}");
    assert_eq!(
        have_names_of_their_own(servers.iter().copied()),
        drawn,
        "{servers:?}"
    );
}

#[test]
fn typ_001_hostile_property_names_stay_inside_string_keys() {
    // Keys that are not identifiers are kept as string keys of a
    // functional TypedDict, so they reach the stub as Python strings.
    let stub = stub_of(&[with_params(
        "probe",
        json!({
            "card": {
                "type": "object",
                "properties": {
                    "a\"b": {"type": "string"},
                    "x\ny": {"type": "string"},
                    "\"}); import os #": {"type": "string"},
                    "back\\slash": {"type": "string"},
                    "rtl\u{202E}\u{200B}": {"type": "string"},
                    "nul\u{0}": {"type": "string"}
                }
            }
        }),
        &["card"],
    )]);

    assert_eq!(stub.function_names(), ["probe"]);
    for stmt in &stub.module.body {
        match stmt {
            Stmt::FunctionDef(_) | Stmt::ClassDef(_) | Stmt::Assign(_) => {}
            Stmt::ImportFrom(import) => assert!(
                import
                    .module
                    .as_ref()
                    .is_some_and(|m| m.as_str() == "typing"),
                "an import other than typing: {}",
                stub.text(stmt)
            ),
            other => {
                assert!(
                    docstring(std::slice::from_ref(other)).is_some(),
                    "unexpected top-level statement: {}",
                    stub.text(stmt)
                );
            }
        }
    }
    for bad in ['\u{0}', '\u{202E}', '\u{200B}'] {
        assert!(
            !stub.source.contains(bad),
            "U+{:04X} written as it is:\n{}",
            u32::from(bad),
            stub.source
        );
    }
}
