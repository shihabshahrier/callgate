//! fuzzes: callgate_catalog::ModuleStub
//!
//! #567, the architect's amendment 8110955972 on #580, point 3: a server's
//! stub section is no script and has no byte bound; the pre-scan's token
//! count holds it, which is enough because the scan and the parser read the
//! same tokens of a text with valid syntax. So for any `tools/list`, every
//! section of the stubs as `serve` writes them has valid syntax, and the
//! writer never panics. As `serve` writes them (`listing.rs`,
//! `script_tools_named`): the server's one naming over all its tools, then
//! each tool offered, with its note, in the server's module under its lock
//! or none, or quarantined, as a bare `def` under the name the naming
//! reserved for it.
//!
//! The input is JSON: an object of servers by name, each
//! `{"tools": [[<tool>, <quarantined>], …], "notes": [<note or null>, …],
//! "lock": <text or null>}`, where a note is `{"sentence", "tag",
//! "direct_only", "observed": {"schema", "results", "past_bound"} or null}`
//! and the notes go to the offered tools in order. A server name `serve`
//! would refuse, and a tool rmcp does not read, are left out, as `serve`
//! leaves them out.
#![no_main]

use std::collections::BTreeMap;

use callgate_catalog::plan::STACK_BYTES;
use callgate_catalog::{Note, ObservedType, python_functions, python_module_stub_named};
use callgate_proto::python::{QUARANTINE_MARK, stub_sections};
use libfuzzer_sys::fuzz_target;
use rmcp::model::Tool;
use serde::Deserialize;
use serde_json::Value;

/// Longest server name `serve` takes (`config.rs`, `MAX_SERVER_NAME`).
const MAX_SERVER_NAME: usize = 64;

#[derive(Deserialize)]
struct Server {
    #[serde(default)]
    tools: Vec<(Value, bool)>,
    #[serde(default)]
    notes: Vec<Option<NoteInput>>,
    #[serde(default)]
    lock: Option<String>,
}

#[derive(Deserialize)]
struct NoteInput {
    #[serde(default)]
    sentence: String,
    #[serde(default)]
    tag: String,
    #[serde(default)]
    direct_only: bool,
    #[serde(default)]
    observed: Option<ObservedInput>,
}

#[derive(Deserialize)]
struct ObservedInput {
    schema: Value,
    #[serde(default)]
    results: u64,
    #[serde(default)]
    past_bound: bool,
}

/// A server name `serve` takes (`config.rs`, `is_name`): letters, digits,
/// `_` and `-`, at most [`MAX_SERVER_NAME`] of them.
fn server_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_SERVER_NAME
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

fuzz_target!(|data: &[u8]| {
    let Ok(servers) = serde_json::from_slice::<BTreeMap<String, Server>>(data) else {
        return;
    };
    let mut stubs = String::new();
    let mut written = 0;
    for (server, input) in &servers {
        if !server_name(server) {
            continue;
        }
        let listed: Vec<(Tool, bool)> = input
            .tools
            .iter()
            .filter_map(|(tool, held)| Some((serde_json::from_value(tool.clone()).ok()?, *held)))
            .collect();
        let all: Vec<Tool> = listed.iter().map(|(tool, _)| tool.clone()).collect();
        let naming = python_functions(&all);
        let (mut shown, mut offered_names, mut held_names) = (Vec::new(), Vec::new(), Vec::new());
        for ((tool, held), function) in listed.into_iter().zip(naming) {
            if held {
                held_names.push(function);
            } else {
                shown.push(tool);
                offered_names.push(function);
            }
        }
        let notes: Vec<Option<Note>> = (0..shown.len())
            .map(|at| {
                let note = input.notes.get(at)?.as_ref()?;
                Some(Note {
                    sentence: note.sentence.clone(),
                    tag: note.tag.clone(),
                    observed: note.observed.as_ref().map(|observed| ObservedType {
                        schema: observed.schema.clone(),
                        results: observed.results,
                        past_bound: observed.past_bound,
                    }),
                    direct_only: note.direct_only,
                })
            })
            .collect();
        let module = python_module_stub_named(
            server,
            &shown,
            &offered_names,
            &held_names,
            &notes,
            input.lock.as_deref(),
        )
        .expect("the server's one naming gives each tool one identifier");
        stubs.push_str(&module.text);
        stubs.push('\n');
        for function in &held_names {
            stubs.push_str(&format!(
                "\n{QUARANTINE_MARK}\ndef {function}(**arguments) -> Any: ...\n"
            ));
        }
        written += 1;
    }
    let sections = stub_sections(&stubs);
    assert_eq!(
        sections.len(),
        written,
        "a server's module is not one section"
    );
    for section in &sections {
        // On the stack every thread that parses runs on: the parser grows
        // its own only for its calls, and under the sanitizer libFuzzer's
        // 8 MiB thread is too small for a deep tree (#251).
        let error = stacker::grow(STACK_BYTES, || {
            let parsed = ruff_python_parser::parse_unchecked_source(
                &section.source,
                ruff_python_ast::PySourceType::Python,
            );
            let error = parsed.errors().first().map(|error| error.to_string());
            callgate_proto::tree::teardown(parsed.into_syntax());
            error
        });
        assert!(
            error.is_none(),
            "section {} has a syntax error: {error:?}\n{}",
            section.module,
            section.source
        );
    }
});
