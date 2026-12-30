//! What a model is told about code mode, and its variants (DX-004, #703).
//!
//! A meta-tool's entry in `tools/list` is built in two steps. Its structure,
//! the names, types and limits, is written once ([`structure`]) and holds no
//! `description`. A variant ([`Words`]) then puts its texts in, each at a
//! place the structure names for one, and at no other. So a variant cannot
//! change what a tool takes or gives, only what is said of it.
//!
//! The operator chooses the variant, by `[expose] prompt`. One that has no
//! row in the benchmark report is not measured, and a build takes it only
//! with the feature `unmeasured-prompts`, which no binary we publish is
//! built with.

use callgate_catalog::MAX_RESULTS;
use callgate_proto::MAX_CALLS_IN_FLIGHT;
use rmcp::model::Tool;
use serde_json::{Value, json};

use crate::code::{
    CALL_TOOL, DEFAULT_LIMIT, EXECUTE_CODE, GET_TOOL, MAX_QUERY_CHARS, RESUME_RUN, SEARCH_TOOLS,
};

/// Whether this build takes a variant that is not measured.
pub const TAKES_UNMEASURED: bool = cfg!(feature = "unmeasured-prompts");

/// What `check`, `doctor` and `serve` say of an unmeasured variant in a build
/// that takes one. `cargo xtask package` looks for the first words of it in
/// every binary we ship ("a build for prompt rounds"), so only a build with
/// the feature may hold them: a row reads them in one.
#[cfg(feature = "unmeasured-prompts")]
pub const UNMEASURED: &str = "this is a build for prompt rounds, which takes a prompt variant \
    that is not measured; no release takes it";
/// Never shown: without the feature an unmeasured variant is an error.
#[cfg(not(feature = "unmeasured-prompts"))]
pub const UNMEASURED: &str = "";

/// `[expose] prompt`: which text the model gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Prompt {
    /// The full text.
    #[default]
    Default,
    /// A shorter text that says less, for a model that pays for each token
    /// or loses the thread of a long text.
    Compact,
}

impl Prompt {
    /// Every variant, the default first.
    pub const ALL: [Prompt; 2] = [Prompt::Default, Prompt::Compact];

    /// The variant `name` names in the config.
    pub fn named(name: &str) -> Option<Prompt> {
        Self::ALL.into_iter().find(|prompt| prompt.as_str() == name)
    }

    /// Its name in the config.
    pub fn as_str(self) -> &'static str {
        match self {
            Prompt::Default => "default",
            Prompt::Compact => "compact",
        }
    }

    /// Whether the benchmark report has its row: the default is what every
    /// round was run with, and another variant becomes `true` with its row.
    pub fn measured(self) -> bool {
        match self {
            Prompt::Default => true,
            Prompt::Compact => false,
        }
    }

    /// Whether a build takes this variant, `unmeasured` being whether it takes
    /// one that is not measured ([`TAKES_UNMEASURED`]): what to warn of, if
    /// anything, or the error and its hint.
    pub(crate) fn taken(self, unmeasured: bool) -> Result<Option<String>, (String, String)> {
        let name = self.as_str();
        if self.measured() {
            Ok(None)
        } else if unmeasured {
            Ok(Some(format!(
                "prompt `{name}` in [expose] is not measured: {UNMEASURED}"
            )))
        } else {
            Err((
                format!(
                    "prompt `{name}` in [expose] is not measured, so this callgate does not \
                     take it"
                ),
                "use `default`: a variant is taken from the release that measured it".into(),
            ))
        }
    }

    /// Its texts.
    fn words(self) -> &'static Words {
        match self {
            Prompt::Default => &DEFAULT,
            Prompt::Compact => &COMPACT,
        }
    }

    /// The four meta-tools (EXP-008), as this variant tells of them.
    pub(crate) fn meta_tools(self) -> Vec<Tool> {
        [SEARCH_TOOLS, GET_TOOL, CALL_TOOL, EXECUTE_CODE]
            .map(|name| self.words().tool(name))
            .into()
    }

    /// `resume_run` (APP-006; APP-005's criterion 5), listed with the four
    /// meta-tools when runs can wait for a person: in code mode with an
    /// approval channel configured.
    pub(crate) fn resume_run_tool(self) -> Tool {
        self.words().tool(RESUME_RUN)
    }

    /// The `instructions` a client gets when it connects; none in either
    /// variant today.
    pub(crate) fn instructions(self) -> Option<&'static str> {
        self.words().instructions
    }
}

/// One variant's texts. In them `@CALLS@` and `@RESULTS@` are the limits the
/// code holds, so no text can state another number.
#[derive(Debug)]
struct Words {
    instructions: Option<&'static str>,
    tools: &'static [(&'static str, ToolWords)],
}

/// The texts of one tool: its description, then that of each part of its
/// schemas, by the JSON pointer of the part in the tool's entry.
type ToolWords = &'static [(&'static str, &'static str)];

impl Words {
    fn tool(&self, name: &str) -> Tool {
        let entry = placed(name, self.of(name)).expect("a text stands at a place of its tool");
        serde_json::from_value(entry).expect("a meta-tool is a valid tool")
    }

    fn of(&self, name: &str) -> ToolWords {
        self.tools
            .iter()
            .find(|(tool, _)| *tool == name)
            .map(|(_, words)| *words)
            .expect("a variant has a text for every meta-tool")
    }
}

/// The entry of the meta-tool `name` with each of `words` at its place, or
/// the place that the tool does not declare. A pointer alone is not enough:
/// at `/inputSchema/properties`, `description` would be a parameter.
fn placed(name: &str, words: &[(&str, &str)]) -> Result<Value, String> {
    let (mut entry, places) = structure(name);
    for (at, text) in words {
        let part = entry
            .pointer_mut(at)
            .and_then(Value::as_object_mut)
            .filter(|_| places.contains(at))
            .ok_or_else(|| format!("`{name}` has no place for a text at {at:?}"))?;
        part.insert("description".into(), filled(text).into());
    }
    Ok(entry)
}

/// `text` with the limits in place of their marks.
fn filled(text: &str) -> String {
    text.replace("@CALLS@", &MAX_CALLS_IN_FLIGHT.to_string())
        .replace("@RESULTS@", &MAX_RESULTS.to_string())
}

/// The full text.
static DEFAULT: Words = Words {
    instructions: None,
    tools: &[
        (
            SEARCH_TOOLS,
            &[
                (
                    "",
                    "Find tools by what they do, across every connected server. Returns the \
                     best matches, each as `server.tool` with its Python signature by default. \
                     Use it first when you do not know a tool's exact name; then call the tool \
                     with `call_tool` or from a script with `execute_code`.",
                ),
                (
                    "/inputSchema/properties/query",
                    "What the tool should do, in a few words, such as `list open issues`.",
                ),
                (
                    "/inputSchema/properties/servers",
                    "Search only these servers' tools.",
                ),
                (
                    "/inputSchema/properties/detail",
                    "`name`: `server.tool` only. `signature`: one line of Python per tool. \
                     `full`: each tool's whole stub with its types.",
                ),
                (
                    "/inputSchema/properties/limit",
                    "The most tools to return; at most @RESULTS@ are.",
                ),
            ],
        ),
        (
            GET_TOOL,
            &[
                (
                    "",
                    "Get one tool's Python stub: its parameters and their types, its return \
                     type and its description. Use it before calling a tool whose signature \
                     you have not seen.",
                ),
                (
                    "/inputSchema/properties/name",
                    "The tool, as `server.tool`.",
                ),
                ("/inputSchema/properties/language", "The stub's language."),
            ],
        ),
        (
            CALL_TOOL,
            &[
                (
                    "",
                    "Call one tool and get its result. Use it for a single call. For loops, \
                     filtering, joining results or more than two calls, write a script with \
                     `execute_code` instead: only what it prints comes back. Every call is \
                     checked against the user's policy, and a refused call says why.",
                ),
                (
                    "/inputSchema/properties/tool",
                    "The tool, as `server.tool`.",
                ),
                (
                    "/inputSchema/properties/arguments",
                    "The tool's arguments, as its stub names them.",
                ),
            ],
        ),
        (
            EXECUTE_CODE,
            &[
                (
                    "",
                    "Run a Python script that calls tools as functions, \
                     `server.tool(name=value)` (each server is a module; see `get_tool`), and \
                     prints what you need. Use it for loops, filtering, joining results or \
                     more than two calls: large results stay in the script, and only what it \
                     prints comes back, with the run id and each call's status. Every call in \
                     the script is checked against the user's policy. Independent calls can \
                     run at once: `a, b = await asyncio.gather(svc.x(), svc.y())`, at most \
                     @CALLS@ together, each call written inside `gather(...)`; a refused call \
                     raises at the `await` and the others' results are lost (no \
                     `return_exceptions`). The clock is frozen at the run's start.",
                ),
                ("/inputSchema/properties/code", "The Python script."),
                ("/inputSchema/properties/language", "The script's language."),
                (
                    "/outputSchema/properties/output",
                    "What the script printed, and its final value.",
                ),
                (
                    "/outputSchema/properties/run_id",
                    "The run, for `resume_run` and the journal.",
                ),
                (
                    "/outputSchema/properties/calls",
                    "Each tool call the script made, in order.",
                ),
                (
                    "/outputSchema/properties/truncated",
                    "`false`, or, when the output was cut at its limit, the handle \
                     `callgate.read_output` reads the whole output with (`null` if it could \
                     not be kept), its size and the size shown, in bytes.",
                ),
            ],
        ),
        (
            RESUME_RUN,
            &[
                (
                    "",
                    "Continue a script that `execute_code` reported as waiting for a person's \
                     approval (`approval_pending`). Call it with that answer's `run_id` once \
                     the user says the request is answered. If it is still waiting, you get \
                     `approval_pending` again and nothing is sent; this tool never approves \
                     anything. Once it is answered, the script runs on, and you get what \
                     `execute_code` gives for a finished script; calls it made before are not \
                     made again. Without a `run_id`, it lists this conversation's runs that \
                     wait for approval or have a kept answer.",
                ),
                (
                    "/inputSchema/properties/run_id",
                    "The run, as `execute_code`'s answer named it. Leave it out to list this \
                     conversation's runs.",
                ),
            ],
        ),
    ],
};

/// Every sentence that states a fact has a row in
/// `crates/callgate-cli/tests/it/prompts.rs` that shows it, by the table of
/// docs/reference/prompts.md.
static COMPACT: Words = Words {
    instructions: None,
    tools: &[
        (
            SEARCH_TOOLS,
            &[
                (
                    "",
                    "Find tools by what they do. Returns `server.tool` names with their Python \
                     signatures.",
                ),
                (
                    "/inputSchema/properties/query",
                    "Such as `list open issues`.",
                ),
                ("/inputSchema/properties/servers", "Only these servers."),
                ("/inputSchema/properties/limit", "At most @RESULTS@."),
            ],
        ),
        (
            GET_TOOL,
            &[
                (
                    "",
                    "Get one tool's Python signature, types and description. Read it before the \
                     first call.",
                ),
                ("/inputSchema/properties/name", "As `server.tool`."),
            ],
        ),
        (
            CALL_TOOL,
            &[
                (
                    "",
                    "Call one tool. For loops, filtering or more than two calls, use \
                     `execute_code`.",
                ),
                ("/inputSchema/properties/tool", "As `server.tool`."),
                (
                    "/inputSchema/properties/arguments",
                    "Named as in the signature.",
                ),
            ],
        ),
        (
            EXECUTE_CODE,
            &[(
                "",
                "Run a Python script. Every tool is a function: `r = server.tool(name=value)`, \
                 keyword arguments only. `print` what you need: of the script's data, only what \
                 it prints, its last value and an error's message come back. No files, \
                 network or `yield`.",
            )],
        ),
        (
            RESUME_RUN,
            &[
                (
                    "",
                    "Continue a script that waits for a person's approval. Call it with the \
                     `run_id` from `execute_code` once the user says the request is answered. It \
                     approves nothing.",
                ),
                (
                    "/inputSchema/properties/run_id",
                    "Leave it out to list this conversation's runs.",
                ),
            ],
        ),
    ],
};

/// The entry of the meta-tool `name` without a `description` anywhere: its
/// closed input schema, and its output schema when it has one. With it, the
/// places a text may stand at, by JSON pointer: the tool itself, and each
/// parameter and answer field that a variant may describe.
fn structure(name: &str) -> (Value, &'static [&'static str]) {
    match name {
        SEARCH_TOOLS => (
            json!({
                "name": SEARCH_TOOLS,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": {"type": "string", "maxLength": MAX_QUERY_CHARS},
                        "servers": {"type": "array", "items": {"type": "string"}},
                        "detail": {
                            "type": "string",
                            "enum": ["name", "signature", "full"],
                            "default": "signature"
                        },
                        "limit": {"type": "integer", "minimum": 1, "default": DEFAULT_LIMIT}
                    },
                    "required": ["query"],
                    "additionalProperties": false
                }
            }),
            &[
                "",
                "/inputSchema/properties/query",
                "/inputSchema/properties/servers",
                "/inputSchema/properties/detail",
                "/inputSchema/properties/limit",
            ],
        ),
        GET_TOOL => (
            json!({
                "name": GET_TOOL,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "name": {"type": "string"},
                        "language": {"type": "string", "enum": ["python"], "default": "python"}
                    },
                    "required": ["name"],
                    "additionalProperties": false
                }
            }),
            &[
                "",
                "/inputSchema/properties/name",
                "/inputSchema/properties/language",
            ],
        ),
        CALL_TOOL => (
            json!({
                "name": CALL_TOOL,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "tool": {"type": "string"},
                        "arguments": {"type": "object"}
                    },
                    "required": ["tool"],
                    "additionalProperties": false
                }
            }),
            &[
                "",
                "/inputSchema/properties/tool",
                "/inputSchema/properties/arguments",
            ],
        ),
        EXECUTE_CODE => (
            json!({
                "name": EXECUTE_CODE,
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "code": {"type": "string"},
                        "language": {"type": "string", "enum": ["python"], "default": "python"}
                    },
                    "required": ["code"],
                    "additionalProperties": false
                },
                "outputSchema": {
                    "type": "object",
                    "properties": {
                        "output": {"type": "string"},
                        "run_id": {"type": "string"},
                        "calls": {
                            "type": "array",
                            "items": {
                                "type": "object",
                                "properties": {
                                    "seq": {"type": "integer"},
                                    "tool": {"type": "string"},
                                    "status": {"type": "string"},
                                    "error_code": {"type": "string"}
                                },
                                "required": ["seq", "tool", "status"],
                                "additionalProperties": false
                            }
                        },
                        "truncated": {
                            "oneOf": [
                                {"const": false},
                                {
                                    "type": "object",
                                    "properties": {
                                        "handle": {"type": ["string", "null"]},
                                        "total_bytes": {"type": "integer"},
                                        "returned_bytes": {"type": "integer"}
                                    },
                                    "required": ["handle", "total_bytes", "returned_bytes"],
                                    "additionalProperties": false
                                }
                            ]
                        }
                    },
                    "required": ["output", "run_id", "calls", "truncated"],
                    "additionalProperties": false
                }
            }),
            &[
                "",
                "/inputSchema/properties/code",
                "/inputSchema/properties/language",
                "/outputSchema/properties/output",
                "/outputSchema/properties/run_id",
                "/outputSchema/properties/calls",
                "/outputSchema/properties/truncated",
            ],
        ),
        RESUME_RUN => (
            json!({
                "name": RESUME_RUN,
                "inputSchema": {
                    "type": "object",
                    "properties": {"run_id": {"type": "string"}},
                    "additionalProperties": false
                }
            }),
            &["", "/inputSchema/properties/run_id"],
        ),
        other => unreachable!("{other} is no meta-tool"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every tool of `prompt`, `resume_run` last.
    fn tools(prompt: Prompt) -> Vec<Tool> {
        let mut tools = prompt.meta_tools();
        tools.push(prompt.resume_run_tool());
        tools
    }

    /// Every `description` in `value`, at any depth. A schema's property of
    /// that name is an object, not a text, so it is not one.
    fn descriptions(value: &Value, found: &mut Vec<String>) {
        match value {
            Value::Object(map) => {
                if let Some(Value::String(text)) = map.get("description") {
                    found.push(text.clone());
                }
                map.values().for_each(|part| descriptions(part, found));
            }
            Value::Array(parts) => parts.iter().for_each(|part| descriptions(part, found)),
            _ => {}
        }
    }

    /// The bytes a model is told: every `description` in the tools' entries,
    /// the output schemas' included, and the `instructions` (ruling 2 on
    /// #703).
    fn told(instructions: Option<&str>, tools: &[Tool]) -> usize {
        let mut texts: Vec<String> = instructions.map(str::to_owned).into_iter().collect();
        for tool in tools {
            descriptions(&serde_json::to_value(tool).expect("JSON"), &mut texts);
        }
        texts.iter().map(String::len).sum()
    }

    /// The numbers that stand in `text`, as they are written.
    fn numbers(text: &str) -> Vec<&str> {
        text.split(|c: char| !c.is_ascii_digit())
            .filter(|number| !number.is_empty())
            .collect()
    }

    /// Criterion 4, ruling 2: a variant other than the default is at most half
    /// of its bytes, for the four tools and for `resume_run` apart.
    #[test]
    fn dx_004_a_variant_is_at_most_half_of_the_default() {
        let four = told(None, &Prompt::Default.meta_tools());
        let resume = told(None, &[Prompt::Default.resume_run_tool()]);
        assert_eq!(four, 2106, "the default's texts changed");
        for prompt in Prompt::ALL.into_iter().skip(1) {
            let name = prompt.as_str();
            let its = told(prompt.instructions(), &prompt.meta_tools());
            assert!(its * 2 <= four, "{name}: {its} of {four} bytes");
            let its = told(None, &[prompt.resume_run_tool()]);
            assert!(
                its * 2 <= resume,
                "{name}, resume_run: {its} of {resume} bytes"
            );
        }
    }

    /// Ruling 2, on [`told`], which the bound above rests on: no variant has
    /// `instructions` or an output schema's text today, so only this row
    /// shows that one which gets them has them counted.
    #[test]
    fn dx_004_the_count_holds_the_instructions_and_the_output_schema() {
        let tool: Tool = serde_json::from_value(json!({
            "name": "t", "description": "12345",
            "inputSchema": {"type": "object", "properties": {"a": {"description": "123"}}},
            "outputSchema": {"type": "object", "properties": {"b": {"description": "12"}}},
        }))
        .expect("a tool");
        assert_eq!(told(None, std::slice::from_ref(&tool)), 10);
        assert_eq!(told(Some("1234567"), &[tool]), 17);
    }

    /// Criterion 3, ruling 3: a text states a number only by a mark that is
    /// filled from its constant, or one of `ALLOWED` with its reason.
    #[test]
    fn dx_004_every_number_in_a_variant_is_its_constant() {
        const ALLOWED: [(&str, &str); 0] = [];
        for prompt in Prompt::ALL {
            let words = prompt.words();
            let texts = words.tools.iter().flat_map(|(_, texts)| texts.iter());
            for text in texts.map(|(_, text)| *text).chain(words.instructions) {
                for number in numbers(text) {
                    assert!(
                        ALLOWED.iter().any(|(allowed, _)| *allowed == number),
                        "{}: {number} is typed into {text:?}",
                        prompt.as_str()
                    );
                }
                assert!(!filled(text).contains('@'), "an unfilled mark: {text:?}");
            }
        }
        assert_eq!(
            filled("@CALLS@ @RESULTS@"),
            format!("{MAX_CALLS_IN_FLIGHT} {MAX_RESULTS}")
        );
    }

    /// Criterion 1: the names, types and limits hold no text, and with its
    /// texts taken out a variant's entry is that structure.
    #[test]
    fn dx_004_the_structure_holds_no_text() {
        for tool in tools(Prompt::Default) {
            let mut found = Vec::new();
            descriptions(&structure(&tool.name).0, &mut found);
            assert_eq!(found, Vec::<String>::new(), "{}", tool.name);
        }
    }

    /// Criterion 1: a text stands only at a place its tool declares, each a
    /// tool or one parameter or answer field of it. Anywhere else, `description` could be
    /// a parameter's name.
    #[test]
    fn dx_004_a_text_stands_only_at_a_declared_place() {
        for name in [SEARCH_TOOLS, GET_TOOL, CALL_TOOL, EXECUTE_CODE, RESUME_RUN] {
            let (entry, places) = structure(name);
            for at in places {
                assert!(placed(name, &[(at, "A text.")]).is_ok(), "{name}: {at}");
                let property = at
                    .strip_prefix("/inputSchema/properties/")
                    .or_else(|| at.strip_prefix("/outputSchema/properties/"));
                assert!(
                    at.is_empty() || property.is_some_and(|name| !name.contains('/')),
                    "{name}: {at}"
                );
            }
            for at in [
                "/inputSchema",
                "/inputSchema/properties",
                "/outputSchema",
                "/outputSchema/properties",
                "/outputSchema/properties/calls/items/properties",
                "/inputSchema/properties/none",
                "/none",
            ] {
                let refused = placed(name, &[(at, "A text.")]).expect_err(at);
                assert!(refused.contains(at) && refused.contains(name), "{refused}");
            }
            assert!(entry.is_object());
        }
    }

    /// Criteria 2 and 6, ruling 4: a build takes a measured variant without
    /// a word, and one that is not measured only when it is a build for
    /// prompt rounds; the refusal names it and says which release takes it.
    #[test]
    fn dx_004_a_build_without_the_feature_refuses_an_unmeasured_variant() {
        assert_eq!(Prompt::default(), Prompt::Default);
        for prompt in Prompt::ALL {
            let name = prompt.as_str();
            assert_eq!(Prompt::named(name), Some(prompt));
            if prompt.measured() {
                assert_eq!(prompt.taken(false), Ok(None), "{name}");
                assert_eq!(prompt.taken(true), Ok(None), "{name}");
                continue;
            }
            let (message, hint) = prompt.taken(false).expect_err(name);
            assert!(
                message.contains(name) && message.contains("not measured"),
                "{message}"
            );
            assert!(hint.contains("the release that measured it"), "{hint}");
            let warning = prompt.taken(true).expect(name).expect("a warning");
            assert!(
                warning.contains(name) && warning.contains("not measured"),
                "{warning}"
            );
        }
        assert!(Prompt::Default.measured());
        assert!(
            !Prompt::Compact.measured(),
            "its row lands with this change"
        );
        assert_eq!(Prompt::named("tiny"), None);
    }
}
