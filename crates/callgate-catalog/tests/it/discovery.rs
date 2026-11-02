//! DIS-002 (detail levels) and DIS-003 (`get_tool`), on top of TYP-001's
//! stubs (decisions on #23).
//!
//! - `name`: one `server.tool` per line, in the order asked.
//! - `signature`: one line per tool, in the order asked, and the whole is
//!   valid Python: `def <ident>(<params>) -> <Return>: ...  # <server.tool>
//!   — <first sentence of the description>`, with the same parameters and
//!   return type as the tool's TYP-001 stub. 20 lines fit in 1,000 tokens
//!   (OpenAI's o200k_base, as a reference) and in 4,000 bytes.
//! - `full`: each tool's full stub, as `get_tool` gives it.
//! - `get_tool("server.tool")`: the tool's TYP-001 stub
//!   (`python_tool_stub`); `None` for a name that is no tool.

use callgate_catalog::{Catalog, Detail, python_tool_stub};
use rmcp::model::Tool;
use serde_json::json;

use crate::stubs::{Stub, fixture};

/// The real-world GitHub tools (TYP-001's fixture), as a catalog.
fn github() -> (Catalog, Vec<Tool>) {
    let tools = fixture("github");
    let catalog = Catalog::new(
        tools
            .iter()
            .map(|t| ("github".to_owned(), t.clone()))
            .collect(),
    );
    (catalog, tools)
}

fn tool<'a>(tools: &'a [Tool], name: &str) -> &'a Tool {
    tools
        .iter()
        .find(|t| t.name == name)
        .unwrap_or_else(|| panic!("no tool {name}"))
}

const PICK: &[&str] = &[
    "github.create_issue",
    "github.list_issues",
    "github.get_file_contents",
    "github.create_pull_request",
    "github.get_me",
];

/// The synthetic catalog of the DIS-001 tests.
fn synthetic() -> Catalog {
    let text = std::fs::read_to_string(format!(
        "{}/tests/fixtures/catalog/catalog.json",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("catalog.json");
    let servers: Vec<serde_json::Value> = serde_json::from_str(&text).expect("catalog");
    let mut tools = Vec::new();
    for entry in servers {
        let server = entry["server"].as_str().expect("server").to_owned();
        let list: Vec<Tool> = serde_json::from_value(entry["tools"].clone()).expect("tools");
        tools.extend(list.into_iter().map(|t| (server.clone(), t)));
    }
    Catalog::new(tools)
}

// --- DIS-002 ----------------------------------------------------------------------

#[test]
fn dis_002_each_detail_level_matches_its_snapshot() {
    let (catalog, _) = github();

    for (detail, name) in [
        (Detail::Name, "name"),
        (Detail::Signature, "signature"),
        (Detail::Full, "full"),
    ] {
        insta::assert_snapshot!(format!("detail_{name}"), catalog.describe(PICK, detail));
    }
}

#[test]
fn dis_002_name_is_one_server_tool_per_line_in_order() {
    let (catalog, _) = github();

    let text = catalog.describe(PICK, Detail::Name);

    assert_eq!(text.lines().collect::<Vec<_>>(), PICK);
}

#[test]
fn dis_002_names_that_are_no_tool_are_left_out() {
    let (catalog, _) = github();

    let text = catalog.describe(
        &["github.no_such_tool", "github.get_me", "nope.x"],
        Detail::Name,
    );

    assert_eq!(text.lines().collect::<Vec<_>>(), ["github.get_me"]);
}

#[test]
fn dis_002_signature_lines_are_python_with_the_stubs_signature() {
    let (catalog, tools) = github();

    let text = catalog.describe(PICK, Detail::Signature);
    let lines: Vec<&str> = text.lines().collect();
    let parsed = Stub::of(text.clone());

    assert_eq!(lines.len(), PICK.len(), "one line per tool:\n{text}");
    assert_eq!(parsed.functions().len(), PICK.len());
    for ((line, function), name) in lines.iter().zip(parsed.functions()).zip(PICK) {
        let tool_name = name.strip_prefix("github.").expect("github");
        let stub = Stub::of(python_tool_stub("github", tool(&tools, tool_name)));
        let ident = stub.function_names()[0].clone();
        assert_eq!(function.name.as_str(), ident, "{line}");
        assert_eq!(
            parsed.params(&ident),
            stub.params(&ident),
            "{name}: the signature's parameters differ from the stub's"
        );
        assert_eq!(parsed.returns(&ident), stub.returns(&ident), "{name}");
        let comment = line.split_once("  # ").map(|(_, c)| c).unwrap_or_default();
        assert!(
            comment.starts_with(&format!("{name} — ")),
            "the comment names the tool: {line}"
        );
    }
}

#[test]
fn dis_002_signature_gives_the_first_sentence_of_the_description() {
    let catalog = Catalog::new(vec![(
        "mail".to_owned(),
        serde_json::from_value(json!({
            "name": "send",
            "description": "Send an email to one or more people. Attachments are uploaded first, then linked.\n\nSee also draft.",
            "inputSchema": {"type": "object", "properties": {"to": {"type": "string"}}, "required": ["to"]}
        }))
        .expect("tool"),
    )]);

    let text = catalog.describe(&["mail.send"], Detail::Signature);

    assert!(
        text.trim_end()
            .ends_with("# mail.send — Send an email to one or more people."),
        "{text}"
    );
    assert!(!text.contains("Attachments"), "{text}");
}

#[test]
fn dis_002_twenty_signatures_fit_in_1000_tokens_and_4000_bytes() {
    let catalog = synthetic();
    let hits = catalog.search("list", None, 20);
    let names: Vec<&str> = hits.iter().map(|h| h.tool.as_str()).collect();
    assert_eq!(names.len(), 20);

    let text = catalog.describe(&names, Detail::Signature);
    let tokens = tiktoken_rs::o200k_base()
        .expect("o200k_base")
        .encode_ordinary(&text)
        .len();

    assert_eq!(text.lines().count(), 20);
    assert!(tokens <= 1000, "{tokens} tokens:\n{text}");
    assert!(text.len() <= 4000, "{} bytes:\n{text}", text.len());
}

#[test]
fn dis_002_full_is_each_tools_get_tool_stub() {
    let (catalog, _) = github();

    let text = catalog.describe(PICK, Detail::Full);
    let parsed = Stub::of(text.clone());

    for name in PICK {
        let stub = Stub::of(catalog.get_tool(name).expect("a tool"));
        let ident = stub.function_names()[0].clone();
        assert_eq!(parsed.params(&ident), stub.params(&ident), "{name}");
        assert_eq!(parsed.returns(&ident), stub.returns(&ident), "{name}");
        assert_eq!(parsed.docstring(&ident), stub.docstring(&ident), "{name}");
        // The return type may be a union or a list of classes (#99): each
        // class it names is defined in the output.
        let returns = stub.returns(&ident);
        let classes: Vec<String> = stub.classes().iter().map(|c| c.name.to_string()).collect();
        for word in returns.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')) {
            if classes.iter().any(|class| class == word) {
                parsed.class(word);
            }
        }
    }
}

// --- DIS-003 ----------------------------------------------------------------------

#[test]
fn dis_003_get_tool_is_the_tools_stub() {
    let (catalog, tools) = github();

    for name in PICK {
        let tool_name = name.strip_prefix("github.").expect("github");

        assert_eq!(
            catalog.get_tool(name),
            Some(python_tool_stub("github", tool(&tools, tool_name))),
            "{name}"
        );
    }
}

#[test]
fn dis_003_get_tool_of_no_tool_is_none() {
    let (catalog, _) = github();

    for name in [
        "github.no_such_tool",
        "nope.create_issue",
        "create_issue",
        "",
        "github.",
    ] {
        assert_eq!(catalog.get_tool(name), None, "{name:?}");
    }
}

#[test]
fn dis_003_get_tool_splits_at_the_first_dot() {
    // Server names have no dots; tool names may.
    let catalog = Catalog::new(vec![(
        "repo".to_owned(),
        serde_json::from_value(json!({
            "name": "release.notes",
            "inputSchema": {"type": "object", "properties": {}}
        }))
        .expect("tool"),
    )]);

    let stub = catalog.get_tool("repo.release.notes").expect("the tool");

    assert_eq!(Stub::of(stub).functions().len(), 1);
}
