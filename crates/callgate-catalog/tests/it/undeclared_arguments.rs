//! TYP-001 (#251; the architect's answer (B), comment 8012359249): what a
//! stub says of the arguments its input schema does not declare. The stub
//! is the one description the model, the type checker (EXE-005) and the
//! docs share, so it says when a tool takes keywords it does not name:
//!
//! | Input schema, top level | Function |
//! |---|---|
//! | no `properties`, not closed | `def t(**kwargs: Any)`, and the docstring says the server does not declare the arguments |
//! | no `properties`, `additionalProperties: T` | `def t(**kwargs: T)` |
//! | no `properties`, `additionalProperties: false` | `def t()` |
//! | `properties`, `additionalProperties` `true` or `T` | the declared parameters, then `**kwargs: Any` or `**kwargs: T` |
//! | `properties`, `additionalProperties` absent or `false` | the declared parameters only |
//! | cut by the bound or the visit budget | `def t(**kwargs: Any)` |
//! | a keyword that can admit a name outside the merged `properties` (`anyOf`, `oneOf`, `patternProperties`, `propertyNames`, `if`, `then`, `else`, `dependentSchemas`, `unevaluatedProperties`) | the declared parameters, then `**kwargs: Any` |
//!
//! "Top level" is the merged object: the schema's own keys, and those of a
//! local `$ref` and each `allOf` member, as the declared parameters are
//! read (A3 of the architect's review of #251). An `additionalProperties`
//! `true` that arrives through either takes any keyword too.
//!
//! `get_tool` and `search_tools` (`signature`, `full`) show the same text.

use callgate_catalog::{Catalog, Detail, python_stub};
use rmcp::model::Tool;
use ruff_python_ast::{Expr, Stmt};
use serde_json::{Map, Value, json};

use crate::stubs::Stub;

/// The docstring's sentence for a tool whose server declares no arguments.
const UNDECLARED: &str = "The server does not declare this tool's arguments.";

fn tool(input: Value) -> Tool {
    serde_json::from_value(json!({"name": "t", "description": "A tool.", "inputSchema": input}))
        .expect("a tool")
}

/// What the stub of the tool `t` with input schema `input` says of its
/// arguments.
#[derive(Debug, PartialEq, Eq)]
struct Arguments {
    /// The declared parameters' names, keyword-only, in order.
    named: Vec<String>,
    /// The `**` parameter's name and its annotation as written.
    kwargs: Option<(String, String)>,
}

/// The stub of the module `demo` with the one tool `t`, parsed.
fn stub(input: Value) -> Stub {
    Stub::of(python_stub("demo", &[tool(input)]))
}

fn arguments(stub: &Stub) -> Arguments {
    let function = stub.function("t");
    let parameters = &function.parameters;
    assert!(
        parameters.posonlyargs.is_empty() && parameters.args.is_empty(),
        "a positional parameter:\n{}",
        stub.source
    );
    assert!(parameters.vararg.is_none(), "a `*args`:\n{}", stub.source);
    Arguments {
        named: parameters
            .kwonlyargs
            .iter()
            .map(|p| p.parameter.name.to_string())
            .collect(),
        kwargs: parameters.kwarg.as_ref().map(|kwarg| {
            let annotation = kwarg
                .annotation
                .as_ref()
                .map(|annotation| stub.text(annotation.as_ref()))
                .unwrap_or_default();
            (kwarg.name.to_string(), annotation)
        }),
    }
}

fn docstring(stub: &Stub) -> String {
    match stub.function("t").body.first() {
        Some(Stmt::Expr(expr)) => match expr.value.as_ref() {
            Expr::StringLiteral(literal) => literal.value.to_str().to_owned(),
            _ => String::new(),
        },
        _ => String::new(),
    }
}

fn takes(named: &[&str], kwargs: Option<&str>) -> Arguments {
    Arguments {
        named: named.iter().map(|name| (*name).to_owned()).collect(),
        kwargs: kwargs.map(|annotation| ("kwargs".to_owned(), annotation.to_owned())),
    }
}

/// Row 1: no `properties`, not closed. `{"type": "object"}`, a schema
/// with no type, and `additionalProperties: true` all take any keyword,
/// and the docstring says the server does not declare them.
#[test]
fn typ_001_an_open_schema_without_properties_takes_any_keyword() {
    for input in [
        json!({"type": "object"}),
        json!({}),
        json!({"type": "object", "additionalProperties": true}),
        json!({"type": "object", "required": []}),
    ] {
        let stub = stub(input.clone());
        assert_eq!(arguments(&stub), takes(&[], Some("Any")), "{input}");
        assert!(
            stub.source.contains("def t(**kwargs: Any) -> Any:"),
            "{input}:\n{}",
            stub.source
        );
        assert!(
            docstring(&stub).contains(UNDECLARED),
            "{input}:\n{}",
            stub.source
        );
    }
}

/// Row 2: no `properties`, `additionalProperties: T`: each keyword is a T.
#[test]
fn typ_001_additional_properties_without_properties_types_the_keywords() {
    for (value, annotation) in [
        (json!({"type": "integer"}), "int"),
        (json!({"type": "string"}), "str"),
        (
            json!({"type": "array", "items": {"type": "string"}}),
            "list[str]",
        ),
    ] {
        let input = json!({"type": "object", "additionalProperties": value});
        let stub = stub(input.clone());
        assert_eq!(arguments(&stub), takes(&[], Some(annotation)), "{input}");
        assert!(
            stub.source
                .contains(&format!("def t(**kwargs: {annotation}) -> Any:")),
            "{input}:\n{}",
            stub.source
        );
        assert!(
            !docstring(&stub).contains(UNDECLARED),
            "{input}:\n{}",
            stub.source
        );
    }
}

/// Row 3: no `properties`, closed: no argument, as before.
#[test]
fn typ_001_a_closed_schema_without_properties_takes_no_arguments() {
    let stub = stub(json!({"type": "object", "additionalProperties": false}));
    assert_eq!(arguments(&stub), takes(&[], None));
    assert!(stub.source.contains("def t() -> Any:"), "{}", stub.source);
    assert!(!docstring(&stub).contains(UNDECLARED), "{}", stub.source);
}

/// Row 4: declared parameters, then `**kwargs` when `additionalProperties`
/// is `true` or a schema.
#[test]
fn typ_001_declared_parameters_then_keywords_when_additional_properties_allows_them() {
    for (extra, annotation) in [(json!(true), "Any"), (json!({"type": "integer"}), "int")] {
        let input = json!({
            "type": "object",
            "properties": {"key": {"type": "string"}, "limit": {"type": "integer"}},
            "required": ["key"],
            "additionalProperties": extra
        });
        let stub = stub(input.clone());
        assert_eq!(
            arguments(&stub),
            takes(&["key", "limit"], Some(annotation)),
            "{input}"
        );
        assert!(
            stub.source.contains(&format!(
                "def t(*, key: str, limit: int | None = None, **kwargs: {annotation}) -> Any:"
            )),
            "{input}:\n{}",
            stub.source
        );
        assert!(
            !docstring(&stub).contains(UNDECLARED),
            "{input}:\n{}",
            stub.source
        );
    }
}

/// Row 5: declared parameters only when `additionalProperties` is absent
/// or `false`: absent is read as "the declared names are the names", which
/// lets EXE-005 catch a misspelt one. An empty `properties` declares that
/// there are none.
#[test]
fn typ_001_declared_parameters_only_when_additional_properties_is_absent_or_false() {
    for extra in [None, Some(json!(false))] {
        let mut input = json!({
            "type": "object",
            "properties": {"key": {"type": "string"}},
            "required": ["key"]
        });
        if let Some(extra) = &extra {
            input["additionalProperties"] = extra.clone();
        }
        let stub = stub(input.clone());
        assert_eq!(arguments(&stub), takes(&["key"], None), "{input}");
        assert!(
            stub.source.contains("def t(*, key: str) -> Any:"),
            "{input}:\n{}",
            stub.source
        );
    }
    let stub = stub(json!({"type": "object", "properties": {}}));
    assert_eq!(arguments(&stub), takes(&[], None));
    assert!(!docstring(&stub).contains(UNDECLARED), "{}", stub.source);
}

/// #349's fan: 8 definitions of `fan` references each, which the generator
/// reads `fan`^8 times, over `MAX_STUB_VISITS` at 5.
fn fanned() -> Value {
    let mut defs = Map::new();
    for i in 0..8 {
        let members: Vec<Value> = (0..5)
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

/// Row 6: a stub the bound or the visit budget cut takes any keyword; its
/// docstring says why, as before.
#[test]
fn typ_001_a_stub_cut_by_the_bound_or_the_budget_takes_any_keyword() {
    // Over MAX_SCHEMA_CONTAINERS (4,096): the input schema is refused.
    let properties: Map<String, Value> = (0..4_200).map(|i| (format!("p{i}"), json!({}))).collect();
    let bound = stub(json!({"type": "object", "properties": properties}));
    assert_eq!(arguments(&bound), takes(&[], Some("Any")));
    assert!(
        bound.source.contains("def t(**kwargs: Any) -> Any:"),
        "{}",
        bound.source
    );
    assert!(
        docstring(&bound).contains("Its input schema is refused"),
        "{}",
        bound.source
    );

    let budget = stub(fanned());
    assert_eq!(arguments(&budget), takes(&[], Some("Any")));
    assert!(
        budget.source.contains("def t(**kwargs: Any) -> Any:"),
        "{}",
        budget.source
    );
    assert!(
        docstring(&budget).contains("too large to describe"),
        "{}",
        budget.source
    );
}

/// The `**` parameter never takes a declared parameter's name.
#[test]
fn typ_001_the_keywords_parameter_never_takes_a_declared_name() {
    let stub = stub(json!({
        "type": "object",
        "properties": {"kwargs": {"type": "string"}, "kwargs_2": {"type": "string"}},
        "additionalProperties": true
    }));
    let found = arguments(&stub);
    let (kwargs, annotation) = found.kwargs.clone().expect("a `**` parameter");
    assert_eq!(annotation, "Any", "{}", stub.source);
    assert!(
        !found.named.contains(&kwargs),
        "`**{kwargs}` repeats a parameter:\n{}",
        stub.source
    );
    assert_eq!(found.named, ["kwargs", "kwargs_2"], "{}", stub.source);
}

/// A signature over one line puts one parameter per line, `**kwargs` last.
#[test]
fn typ_001_a_long_signature_keeps_its_keywords_parameter_last() {
    let properties: Map<String, Value> = (0..12)
        .map(|i| {
            (
                format!("parameter_number_{i:02}"),
                json!({"type": "string"}),
            )
        })
        .collect();
    let stub = stub(json!({
        "type": "object",
        "properties": properties,
        "additionalProperties": {"type": "integer"}
    }));
    let found = arguments(&stub);
    assert_eq!(found.named.len(), 12, "{}", stub.source);
    assert_eq!(
        found.kwargs,
        Some(("kwargs".to_owned(), "int".to_owned())),
        "{}",
        stub.source
    );
    assert!(
        stub.source.contains("    **kwargs: int,\n) -> Any:"),
        "{}",
        stub.source
    );
}

/// `search_tools` (`signature` and `full`) and `get_tool` show what the
/// stub says.
#[test]
fn typ_001_search_and_get_tool_show_the_keywords() {
    let catalog = Catalog::new(vec![("demo".to_owned(), tool(json!({"type": "object"})))]);
    let signature = catalog.describe(&["demo.t"], Detail::Signature);
    assert!(
        signature.contains("def t(**kwargs: Any) -> Any: ...  # demo.t"),
        "{signature}"
    );
    let full = catalog.describe(&["demo.t"], Detail::Full);
    assert!(full.contains("def t(**kwargs: Any) -> Any:"), "{full}");
    assert!(full.contains(UNDECLARED), "{full}");
}

// --- A3 of the architect's review of #251: when in doubt, open ------------------------------

/// A declared parameter, and one keyword at the top level that can admit a
/// name outside `properties`: the stub takes `**kwargs: Any` after the
/// parameter, so a call with a name only that keyword admits is not
/// refused. One case per keyword.
#[rstest::rstest]
#[case::any_of("anyOf", json!([{"properties": {"b": {"type": "string"}}}]))]
#[case::one_of("oneOf", json!([{"properties": {"b": {"type": "string"}}}, {"required": ["a"]}]))]
#[case::pattern_properties("patternProperties", json!({"^x_": {"type": "string"}}))]
#[case::property_names("propertyNames", json!({"maxLength": 8}))]
#[case::if_("if", json!({"required": ["a"]}))]
#[case::then("then", json!({"properties": {"b": {"type": "string"}}}))]
#[case::else_("else", json!({"properties": {"b": {"type": "string"}}}))]
#[case::dependent_schemas("dependentSchemas", json!({"a": {"properties": {"b": {"type": "string"}}}}))]
#[case::unevaluated_properties("unevaluatedProperties", json!({"type": "string"}))]
fn typ_001_a_keyword_that_admits_more_names_opens_the_stub(
    #[case] keyword: &str,
    #[case] value: Value,
) {
    let mut input = json!({
        "type": "object",
        "properties": {"a": {"type": "string"}},
        "required": ["a"]
    });
    input[keyword] = value;
    let stub = stub(input.clone());
    assert_eq!(
        arguments(&stub),
        takes(&["a"], Some("Any")),
        "{input}:\n{}",
        stub.source
    );
    assert!(
        stub.source
            .contains("def t(*, a: str, **kwargs: Any) -> Any:"),
        "{input}:\n{}",
        stub.source
    );
}

/// The same keyword inside an `allOf` member or a local `$ref` opens the
/// stub too: the top level is the merged object.
#[rstest::rstest]
#[case::through_all_of(json!({
    "type": "object",
    "allOf": [
        {"properties": {"a": {"type": "string"}}, "required": ["a"]},
        {"oneOf": [{"properties": {"b": {"type": "string"}}}]}
    ]
}))]
#[case::through_ref(json!({
    "type": "object",
    "$ref": "#/$defs/Args",
    "$defs": {"Args": {
        "properties": {"a": {"type": "string"}},
        "required": ["a"],
        "patternProperties": {"^x_": {"type": "string"}}
    }}
}))]
fn typ_001_a_merged_keyword_that_admits_more_names_opens_the_stub(#[case] input: Value) {
    let stub = stub(input.clone());
    assert_eq!(
        arguments(&stub),
        takes(&["a"], Some("Any")),
        "{input}:\n{}",
        stub.source
    );
}

/// A-6 of the delta read of #251 at `23a1ae57`: "when in doubt, open"
/// holds where the merge cannot read. A `$ref` that is no local
/// definition, or whose definition is not there, and a merge deeper than
/// its depth bound (16) may declare names the stub cannot see, so the
/// stub takes `**kwargs: Any` after its parameters. So does `dependencies`,
/// the draft-07 spelling of `dependentSchemas`, and so do `$dynamicRef`
/// and `$recursiveRef`, references the merge does not follow either (F9
/// of the architect's read of `6b650915`).
#[rstest::rstest]
#[case::remote_ref(json!({
    "type": "object",
    "properties": {"a": {"type": "string"}},
    "required": ["a"],
    "$ref": "https://example.com/args.json"
}))]
#[case::missing_def(json!({
    "type": "object",
    "properties": {"a": {"type": "string"}},
    "required": ["a"],
    "$ref": "#/$defs/Missing",
    "$defs": {"Other": {"properties": {"b": {"type": "string"}}}}
}))]
#[case::ref_that_is_no_def(json!({
    "type": "object",
    "properties": {"a": {"type": "string"}},
    "required": ["a"],
    "allOf": [{"$ref": "#/properties/a"}]
}))]
#[case::past_the_depth_bound(merged_past_the_depth_bound())]
#[case::dependencies(json!({
    "type": "object",
    "properties": {"a": {"type": "string"}},
    "required": ["a"],
    "dependencies": {"a": {"properties": {"b": {"type": "string"}}}}
}))]
#[case::dynamic_ref(json!({
    "type": "object",
    "properties": {"a": {"type": "string"}},
    "required": ["a"],
    "$dynamicRef": "#meta"
}))]
#[case::recursive_ref(json!({
    "type": "object",
    "properties": {"a": {"type": "string"}},
    "required": ["a"],
    "allOf": [{"$recursiveRef": "#"}]
}))]
fn typ_001_a_part_the_merge_cannot_read_opens_the_stub(#[case] input: Value) {
    let stub = stub(input.clone());
    assert_eq!(
        arguments(&stub),
        takes(&["a"], Some("Any")),
        "{input}:\n{}",
        stub.source
    );
}

/// An object whose `allOf` members nest 20 deep, past the merge's depth
/// bound of 16, the innermost declaring `z`.
fn merged_past_the_depth_bound() -> Value {
    let mut inner = json!({"properties": {"z": {"type": "string"}}});
    for _ in 0..20 {
        inner = json!({"allOf": [inner]});
    }
    json!({
        "type": "object",
        "properties": {"a": {"type": "string"}},
        "required": ["a"],
        "allOf": [inner]
    })
}

/// `dependentRequired` only says which declared names go together: it
/// admits no name, so it keeps the stub closed (A-6 of the delta read).
#[test]
fn typ_001_dependent_required_keeps_the_stub_closed() {
    let input = json!({
        "type": "object",
        "properties": {"a": {"type": "string"}, "c": {"type": "string"}},
        "required": ["a"],
        "dependentRequired": {"c": ["a"]}
    });
    let stub = stub(input.clone());
    assert_eq!(arguments(&stub).kwargs, None, "{input}:\n{}", stub.source);
}

/// `additionalProperties: true` read from the merged object: through an
/// `allOf` member or a local `$ref`, the stub takes `**kwargs: Any`.
#[rstest::rstest]
#[case::through_all_of(json!({
    "type": "object",
    "properties": {"a": {"type": "string"}},
    "required": ["a"],
    "allOf": [{"additionalProperties": true}]
}))]
#[case::through_ref(json!({
    "type": "object",
    "$ref": "#/$defs/Args",
    "$defs": {"Args": {
        "properties": {"a": {"type": "string"}},
        "required": ["a"],
        "additionalProperties": true
    }}
}))]
fn typ_001_additional_properties_is_read_from_the_merged_object(#[case] input: Value) {
    let stub = stub(input.clone());
    assert_eq!(
        arguments(&stub),
        takes(&["a"], Some("Any")),
        "{input}:\n{}",
        stub.source
    );
}

/// What stays closed: declared parameters with no keyword that admits more
/// names, `additionalProperties` absent or `false` wherever it is, keep
/// the declared parameters only (row 5), so a misspelt name is still found.
/// So does a schema whose own `additionalProperties` is `false` with no
/// `patternProperties`, whatever else it has: no keyword can admit a name
/// past it, and a `oneOf` that only says which declared names go together
/// keeps finding a misspelt one.
#[test]
fn typ_001_a_merged_object_with_nothing_that_admits_more_names_stays_closed() {
    for input in [
        json!({
            "type": "object",
            "properties": {"a": {"type": "string"}, "c": {"type": "string"}},
            "additionalProperties": false,
            "oneOf": [{"required": ["a"]}, {"required": ["c"]}]
        }),
        json!({
            "type": "object",
            "allOf": [{"properties": {"a": {"type": "string"}}, "required": ["a"]}]
        }),
        json!({
            "type": "object",
            "properties": {"a": {"type": "string"}},
            "required": ["a"],
            "allOf": [{"additionalProperties": false}]
        }),
    ] {
        let stub = stub(input.clone());
        let found = arguments(&stub);
        assert_eq!(found.kwargs, None, "{input}:\n{}", stub.source);
        assert!(
            found.named.iter().any(|name| name == "a"),
            "{input}:\n{}",
            stub.source
        );
    }
}
