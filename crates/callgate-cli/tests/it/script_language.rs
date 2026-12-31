//! EXE-004 (#739): what the script language does with each construct, as
//! the real worker runs it through `serve`, and what is said of it: the
//! reason of an unsupported feature, `runtime.md` and ADR-005, and the
//! answer to a built-in of Python that this Python does not have.
//!
//! [`TABLE`] was written from runs on Monty 1.7.0 through `serve`, not from
//! the docs. `exe_004_each_construct_does_what_the_table_says` holds it, so
//! an update of Monty that changes an entry fails that row; the other rows
//! hold what is said against the table.

use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Value, json};
use tokio::process::{Child, Command};

use crate::support::{ServeStderr, TYPECHECK_ENV, absent_checker, with_sandbox};

const LIMIT: Duration = Duration::from_secs(30);
const KEY: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";

/// What a script does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Does {
    /// It runs, and prints this line.
    Runs(&'static str),
    /// It is refused before it runs, as a feature this Python does not have
    /// (`unsupported_feature`), with Monty's own sentence: Monty "does not
    /// yet support" this.
    Refused(&'static str),
    /// It fails at the run with an exception of this class, which it does
    /// not catch.
    Fails(&'static str),
}

/// One construct of the language.
struct Entry {
    /// The ways the reason and the docs may name it. A name several entries
    /// share names each of them.
    names: &'static [&'static str],
    code: &'static str,
    does: Does,
}

const DECORATORS: &str = "method decorators (classmethod/staticmethod/property)";

/// What the script language does with each construct, from runs on Monty
/// 1.7.0 through `serve`: what criterion 1 of #739 lists, each as its own
/// entry, and everything the reason and the docs named on `main` at
/// `8aa452ee`.
const TABLE: &[Entry] = &[
    Entry {
        names: &[
            "inheritance between a script's own classes",
            "class inheritance",
            "classes with inheritance",
            "inheritance",
        ],
        code: "class A:\n    x = 1\n    def f(self):\n        return 'A.f'\n\
               class B(A):\n    pass\nb = B()\nprint(b.f(), b.x, isinstance(b, A))",
        does: Does::Runs("A.f 1 True"),
    },
    Entry {
        names: &["`super()`", "`super`"],
        code: "class A:\n    def f(self):\n        return 'A'\n\
               class B(A):\n    def f(self):\n        return super().f() + 'B'\nprint(B().f())",
        does: Does::Fails("NameError"),
    },
    Entry {
        names: &[
            "subclasses of built-in classes",
            "subclassing a built-in class",
            "inheritance from a built-in class",
            "user-defined exceptions",
            "subclasses of `Exception`",
        ],
        code: "class E(Exception):\n    pass\nprint(E)",
        does: Does::Fails("TypeError"),
    },
    Entry {
        names: &[
            "subclasses of built-in classes",
            "subclassing a built-in class",
            "inheritance from a built-in class",
        ],
        code: "class L(list):\n    pass\nprint(L([1]))",
        does: Does::Fails("TypeError"),
    },
    Entry {
        names: &["metaclasses", "a metaclass"],
        code: "class Meta(type):\n    pass\nclass C(metaclass=Meta):\n    pass\nprint(C)",
        does: Does::Refused("metaclasses"),
    },
    Entry {
        names: &["`@property`", "method decorators"],
        code: "class C:\n    @property\n    def v(self):\n        return 2\nprint(C().v)",
        does: Does::Refused(DECORATORS),
    },
    Entry {
        names: &["`@classmethod`", "method decorators"],
        code: "class C:\n    @classmethod\n    def make(cls):\n        return cls.__name__\n\
               print(C.make())",
        does: Does::Refused(DECORATORS),
    },
    Entry {
        names: &["`@staticmethod`", "method decorators"],
        code: "class C:\n    @staticmethod\n    def two():\n        return 2\nprint(C.two())",
        does: Does::Refused(DECORATORS),
    },
    Entry {
        names: &["`yield`", "generator functions", "generators"],
        code: "def g():\n    yield 1\nprint(list(g()))",
        does: Does::Refused("yield expressions"),
    },
    Entry {
        names: &["generator expressions"],
        code: "print(sum(i for i in range(4)))",
        does: Does::Runs("6"),
    },
    Entry {
        names: &["`del`"],
        code: "x = [1, 2]\ndel x[0]\nprint(x)",
        does: Does::Refused("the 'del' statement"),
    },
    Entry {
        names: &["`async with`"],
        code: "class C:\n    async def __aenter__(self):\n        return 1\n\
               \x20   async def __aexit__(self, *args):\n        return False\n\
               async def main():\n    async with C() as v:\n        return v\nprint(await main())",
        does: Does::Refused("async context managers (async with)"),
    },
    Entry {
        names: &["`async for`"],
        code: "class C:\n    def __aiter__(self):\n        return self\n\
               \x20   async def __anext__(self):\n        raise StopAsyncIteration\n\
               async def main():\n    async for v in C():\n        pass\n    return 'done'\n\
               print(await main())",
        does: Does::Refused("async for loops"),
    },
    Entry {
        names: &["`enum`"],
        code: "import enum\nprint('imported')",
        does: Does::Fails("ModuleNotFoundError"),
    },
    Entry {
        names: &["`contextlib`"],
        code: "import contextlib\nprint('imported')",
        does: Does::Fails("ModuleNotFoundError"),
    },
    Entry {
        names: &["`io`"],
        code: "import io\nprint('imported')",
        does: Does::Fails("ModuleNotFoundError"),
    },
    Entry {
        names: &["`struct`"],
        code: "import struct\nprint('imported')",
        does: Does::Fails("ModuleNotFoundError"),
    },
    Entry {
        names: &["`logging`"],
        code: "import logging\nprint('imported')",
        does: Does::Fails("ModuleNotFoundError"),
    },
    Entry {
        names: &["`uuid`"],
        code: "import uuid\nprint('imported')",
        does: Does::Fails("ModuleNotFoundError"),
    },
    Entry {
        names: &["`urllib`"],
        code: "import urllib\nprint('imported')",
        does: Does::Fails("ModuleNotFoundError"),
    },
    Entry {
        names: &["third-party packages"],
        code: "import numpy\nprint('imported')",
        does: Does::Fails("ModuleNotFoundError"),
    },
    Entry {
        names: &["`json`"],
        code: "import json\nprint(json.dumps([1]))",
        does: Does::Runs("[1]"),
    },
];

/// Words a list of what is missing may hold besides the names of entries.
const FILLERS: &[&str] = &[
    "and", "or", "nor", "the", "several", "stdlib", "standard", "library", "modules",
];

/// Where a list of what is missing begins in a sentence: after the first of
/// these.
const LIST_STARTS: &[&str] = &["without ", "does not support ", "has no ", "lacks "];

/// Every public name of the `builtins` module of CPython 3.14, with what
/// `site` adds there (`exit`, `quit`, `help`, `copyright`, `credits`,
/// `license`): no name that begins with `_`, but for `__import__`. Made with
/// CPython 3.14.8, `site` on, by
/// `python3.14 -c "import builtins; print(sorted(n for n in dir(builtins) if not n.startswith('_') or n == '__import__'))"`.
const BUILTINS: [&str; 151] = [
    "ArithmeticError",
    "AssertionError",
    "AttributeError",
    "BaseException",
    "BaseExceptionGroup",
    "BlockingIOError",
    "BrokenPipeError",
    "BufferError",
    "BytesWarning",
    "ChildProcessError",
    "ConnectionAbortedError",
    "ConnectionError",
    "ConnectionRefusedError",
    "ConnectionResetError",
    "DeprecationWarning",
    "EOFError",
    "Ellipsis",
    "EncodingWarning",
    "EnvironmentError",
    "Exception",
    "ExceptionGroup",
    "False",
    "FileExistsError",
    "FileNotFoundError",
    "FloatingPointError",
    "FutureWarning",
    "GeneratorExit",
    "IOError",
    "ImportError",
    "ImportWarning",
    "IndentationError",
    "IndexError",
    "InterruptedError",
    "IsADirectoryError",
    "KeyError",
    "KeyboardInterrupt",
    "LookupError",
    "MemoryError",
    "ModuleNotFoundError",
    "NameError",
    "None",
    "NotADirectoryError",
    "NotImplemented",
    "NotImplementedError",
    "OSError",
    "OverflowError",
    "PendingDeprecationWarning",
    "PermissionError",
    "ProcessLookupError",
    "PythonFinalizationError",
    "RecursionError",
    "ReferenceError",
    "ResourceWarning",
    "RuntimeError",
    "RuntimeWarning",
    "StopAsyncIteration",
    "StopIteration",
    "SyntaxError",
    "SyntaxWarning",
    "SystemError",
    "SystemExit",
    "TabError",
    "TimeoutError",
    "True",
    "TypeError",
    "UnboundLocalError",
    "UnicodeDecodeError",
    "UnicodeEncodeError",
    "UnicodeError",
    "UnicodeTranslateError",
    "UnicodeWarning",
    "UserWarning",
    "ValueError",
    "Warning",
    "ZeroDivisionError",
    "__import__",
    "abs",
    "aiter",
    "all",
    "anext",
    "any",
    "ascii",
    "bin",
    "bool",
    "breakpoint",
    "bytearray",
    "bytes",
    "callable",
    "chr",
    "classmethod",
    "compile",
    "complex",
    "copyright",
    "credits",
    "delattr",
    "dict",
    "dir",
    "divmod",
    "enumerate",
    "eval",
    "exec",
    "exit",
    "filter",
    "float",
    "format",
    "frozenset",
    "getattr",
    "globals",
    "hasattr",
    "hash",
    "help",
    "hex",
    "id",
    "input",
    "int",
    "isinstance",
    "issubclass",
    "iter",
    "len",
    "license",
    "list",
    "locals",
    "map",
    "max",
    "memoryview",
    "min",
    "next",
    "object",
    "oct",
    "open",
    "ord",
    "pow",
    "print",
    "property",
    "quit",
    "range",
    "repr",
    "reversed",
    "round",
    "set",
    "setattr",
    "slice",
    "sorted",
    "staticmethod",
    "str",
    "sum",
    "super",
    "tuple",
    "type",
    "vars",
    "zip",
];

/// The name of the worker's list of the names of [`BUILTINS`] that this
/// Python does not have (criterion 4 of #739, as amended): a `const` or
/// `static` of string literals in a source of `crates/callgate-worker/src`.
/// The row reads it from the source when it runs, so the other rows of this
/// binary build before the list is there.
const MISSING_LIST: &str = "MISSING_BUILTINS";

/// A directory with a config whose server `svc` has tools that scripts may
/// call: `ping`, or the ones [`Setup::with_tools`] names.
struct Setup {
    dir: tempfile::TempDir,
    _svc: StdioMock,
}

impl Setup {
    fn new() -> Setup {
        Setup::with_tools(&["ping"])
    }

    fn with_tools(names: &[&str]) -> Setup {
        let dir = tempfile::tempdir().expect("dir");
        let tools: Vec<Value> = names
            .iter()
            .map(|name| {
                json!({"name": name, "description": "Answer.", "inputSchema": {"type": "object"}})
            })
            .collect();
        let responses: serde_json::Map<String, Value> = names
            .iter()
            .map(|name| (name.to_string(), json!({"text": "answered"})))
            .collect();
        let svc = StdioMock::new(
            &Scenario::from_json(
                &json!({"name": "svc", "tools": tools, "responses": responses}).to_string(),
            )
            .expect("a valid scenario"),
        );
        let allowed: Vec<String> = names.iter().map(|name| format!("svc.{name}")).collect();
        let config = format!(
            "version = 1\n\n[expose]\nmode = \"code\"\n\n[journal]\nstore = {journal:?}\n\n\
             [secrets]\nbackend = \"env\"\n\n\
             [server.svc]\ncommand = {:?}\nargs = {:?}\n\n\
             [[rule]]\nid = \"reads\"\ntools = {allowed:?}\nverdict = \"allow\"\n",
            svc.program().display().to_string(),
            svc.args(),
            journal = format!("sqlite:{}", dir.path().join("journal.db").display()),
        );
        callgate_testkit::home::write_config(&dir.path().join("callgate.toml"), &config);
        Setup { dir, _svc: svc }
    }

    /// `serve`, with its type checker when `checked`. Without it, a script
    /// whose calls do not match their stubs still reaches the worker; one
    /// script per `serve` then (see [`absent_checker`]).
    async fn serve(&self, checked: bool) -> Served {
        let dir = self.dir.path();
        let mut command = Command::new(env!("CARGO_BIN_EXE_callgate"));
        command
            .args(["serve", "--stdio"])
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("TMPDIR", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .env("CALLGATE_SECRET_CALLGATE_RESULT_KEY", KEY)
            .env("CALLGATE_SECRET_CALLGATE_JOURNAL_MAC", KEY)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        if !checked {
            command.env(TYPECHECK_ENV, absent_checker(dir));
        }
        let mut child = command.spawn().expect("start callgate serve");
        let stderr = ServeStderr::default();
        stderr.keep(&mut child);
        let transport =
            IntoTransport::<RoleClient, std::io::Error, TransportAdapterAsyncRW>::into_transport((
                child.stdout.take().expect("stdout"),
                child.stdin.take().expect("stdin"),
            ));
        let client = tokio::time::timeout(
            LIMIT,
            rmcp::serve_client_with_lifecycle((), transport, Revision::V2026_07_28.lifecycle()),
        )
        .await
        .expect("handshake in time")
        .expect("handshake with callgate serve --stdio");
        Served {
            client,
            stderr,
            _child: child,
        }
    }
}

struct Served {
    client: Client,
    stderr: ServeStderr,
    _child: Child,
}

impl Served {
    /// The answer to `execute_code` with `code`, sent again only while the
    /// sandbox starts.
    async fn run(&self, code: &str) -> Value {
        let Value::Object(arguments) = json!({"code": code}) else {
            unreachable!("an object")
        };
        with_sandbox(&self.stderr, async || {
            let request =
                CallToolRequestParams::new("execute_code").with_arguments(arguments.clone());
            let answer = tokio::time::timeout(LIMIT, self.client.call_tool(request))
                .await
                .expect("an answer in time")
                .expect("an answer");
            serde_json::to_value(answer).expect("JSON")
        })
        .await
    }
}

/// The text the model reads of `answer`.
fn text(answer: &Value) -> &str {
    answer["content"][0]["text"].as_str().unwrap_or_default()
}

/// Whether `answer` is a run that printed `line` and nothing else.
fn printed(answer: &Value, line: &str) -> bool {
    answer["isError"] != json!(true)
        && answer["structuredContent"]["output"].as_str() == Some(&format!("{line}\n"))
}

/// Whether `answer` shows the script did what `does` says.
fn did(answer: &Value, does: Does) -> bool {
    let failed =
        answer["isError"] == json!(true) && answer["structuredContent"]["code"] == "script_error";
    let text = text(answer);
    match does {
        Does::Runs(line) => printed(answer, line),
        Does::Refused(sentence) => {
            failed
                && text.contains("uses a feature callgate's Python does not have")
                && text.contains(&format!("does not yet support {sentence}."))
        }
        Does::Fails(class) => {
            failed && text.contains("The script failed") && text.contains(&format!(": {class}:"))
        }
    }
}

/// The entries `text` names, and the words of it that name no entry and are
/// not [`FILLERS`]. The longest names are read first, so "inheritance from a
/// built-in class" is not read as "inheritance".
fn named(text: &str) -> (Vec<&'static Entry>, Vec<String>) {
    let mut names: Vec<&str> = TABLE
        .iter()
        .flat_map(|entry| entry.names.iter().copied())
        .collect();
    names.sort_by_key(|name| std::cmp::Reverse(name.len()));
    let mut rest = text.to_lowercase();
    let mut found: Vec<&Entry> = Vec::new();
    for name in names {
        let lower = name.to_lowercase();
        if !rest.contains(&lower) {
            continue;
        }
        // A name read stands as a mark that no other name holds.
        rest = rest.replace(&lower, "\u{1}");
        for entry in TABLE.iter().filter(|entry| entry.names.contains(&name)) {
            if !found.iter().any(|known| std::ptr::eq(*known, entry)) {
                found.push(entry);
            }
        }
    }
    let leftover = rest
        .split(|c: char| c.is_whitespace() || ",;:/()\u{1}".contains(c))
        .filter(|word| !word.is_empty() && !FILLERS.contains(word))
        .map(str::to_owned)
        .collect();
    (found, leftover)
}

/// What is wrong with `list`, a list of what scripts lack said in `place`:
/// an entry it names that runs, a word of it that names no entry, and, when
/// `whole`, an entry that does not run and that it does not name.
fn problems_of(list: &str, place: &str, whole: bool) -> Vec<String> {
    let (found, leftover) = named(list);
    let mut problems = Vec::new();
    for entry in &found {
        if let Does::Runs(_) = entry.does {
            problems.push(format!(
                "{place} names {:?}, which runs: {:?}",
                entry.names[0], entry.code
            ));
        }
    }
    if !leftover.is_empty() {
        problems.push(format!(
            "{place} says {leftover:?}, which names no entry of the table"
        ));
    }
    if whole {
        for entry in TABLE {
            let runs = matches!(entry.does, Does::Runs(_));
            if !runs && !found.iter().any(|known| std::ptr::eq(*known, entry)) {
                problems.push(format!(
                    "{place} does not name {:?}, which does not run: {:?}",
                    entry.names[0], entry.code
                ));
            }
        }
    }
    problems
}

/// What names the entries that run in `text`, which is not a list of its
/// own: a cell of a table, or a line with a list in it among other words.
fn names_what_runs(text: &str, place: &str) -> Vec<String> {
    named(text)
        .0
        .into_iter()
        .filter(|entry| matches!(entry.does, Does::Runs(_)))
        .map(|entry| format!("{place} names {:?}, which runs: {text:?}", entry.names[0]))
        .collect()
}

/// The list in `sentence`: what follows the first of [`LIST_STARTS`], up to
/// its end.
fn list_in(sentence: &str) -> Option<&str> {
    LIST_STARTS
        .iter()
        .filter_map(|start| {
            sentence
                .find(start)
                .map(|at| (at, &sentence[at + start.len()..]))
        })
        .min_by_key(|(at, _)| *at)
        .map(|(_, list)| list.trim_end().trim_end_matches('.'))
}

/// Criterion 1: each construct does what the table says, in the real
/// worker. The table was written from runs; an update of Monty that changes
/// an entry fails here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exe_004_each_construct_does_what_the_table_says() {
    let setup = Setup::new();
    let served = setup.serve(true).await;
    let mut wrong = Vec::new();
    for entry in TABLE {
        let answer = served.run(entry.code).await;
        if !did(&answer, entry.does) {
            wrong.push(format!(
                "{:?}: the table says {:?}, the run: {}",
                entry.code,
                entry.does,
                text(&answer)
            ));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Criterion 2: the reason of an unsupported feature names only what the
/// table shows does not run, and nothing that is no entry of it; so it does
/// not name inheritance between a script's own classes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exe_004_the_reason_names_only_what_does_not_run() {
    let setup = Setup::new();
    let served = setup.serve(true).await;
    let mut reasons = std::collections::BTreeSet::new();
    for entry in TABLE {
        if let Does::Refused(_) = entry.does {
            let answer = served.run(entry.code).await;
            assert!(did(&answer, entry.does), "{:?}: {answer}", entry.code);
            let reason = answer["structuredContent"]["reason"]
                .as_str()
                .unwrap_or_else(|| panic!("no reason: {answer}"));
            reasons.insert(reason.to_owned());
        }
    }
    let [reason] = Vec::from_iter(reasons)
        .try_into()
        .unwrap_or_else(|reasons| {
            panic!("one reason for every feature Monty refuses, not {reasons:#?}")
        });
    let list = list_in(&reason).unwrap_or_else(|| {
        panic!("the reason {reason:?} has no list of what is missing after one of {LIST_STARTS:?}")
    });
    let (found, _) = named(list);
    let mut problems = problems_of(list, "the reason", false);
    if found.is_empty() {
        problems.push("the reason names no entry of the table".to_owned());
    }
    assert!(problems.is_empty(), "{reason:?}: {problems:#?}");
}

/// Criterion 3: `runtime.md`'s paragraph before "Type checking" lists what
/// does not run and nothing that runs, as the table shows; Tier 1's row and
/// ADR-005 name nothing that runs.
#[test]
fn exe_004_the_docs_say_what_the_table_says() {
    let runtime = include_str!("../../../../docs/architecture/runtime.md");
    let decisions = include_str!("../../../../docs/architecture/decisions.md");
    let mut problems = Vec::new();
    let before = runtime
        .split("\n## Type checking")
        .next()
        .expect("the text before \"Type checking\"");
    let paragraph = before
        .trim_end()
        .rsplit("\n\n")
        .next()
        .expect("a paragraph");
    let sentence = paragraph.split(". ").next().expect("a sentence");
    match list_in(sentence) {
        Some(list) => problems.extend(problems_of(list, "runtime.md's paragraph", true)),
        None => problems.push(format!(
            "runtime.md's paragraph before \"Type checking\" does not begin with a list of \
             what scripts lack, after one of {LIST_STARTS:?}: {sentence:?}"
        )),
    }
    let tier = runtime
        .lines()
        .find(|line| line.starts_with("| 1 "))
        .expect("Tier 1's row");
    problems.extend(names_what_runs(tier, "runtime.md's Tier 1 row"));
    let adr = decisions
        .split("\n## ")
        .find(|section| section.starts_with("ADR-005"))
        .expect("ADR-005");
    for line in adr.lines().filter(|line| line.contains("subset")) {
        problems.extend(names_what_runs(line, "ADR-005"));
    }
    assert!(problems.is_empty(), "{problems:#?}");
}

/// The names in the worker's list of the built-ins this Python does not
/// have, as its source spells them, or `None` when no source keeps one.
fn missing_builtins() -> Option<Vec<String>> {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../callgate-worker/src");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .expect("the worker's sources")
        .map(|file| file.expect("a file").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "rs"))
        .collect();
    files.sort();
    for file in files {
        let source = std::fs::read_to_string(&file).expect("a source");
        let at = ["const ", "static "]
            .iter()
            .find_map(|kind| source.find(&format!("{kind}{MISSING_LIST}:")));
        let Some(at) = at else { continue };
        let rest = &source[at..];
        let end = rest
            .find("];")
            .unwrap_or_else(|| panic!("the end of `{MISSING_LIST}` in {}", file.display()));
        let names = rest[..end]
            .split('"')
            .skip(1)
            .step_by(2)
            .map(str::to_owned)
            .collect();
        return Some(names);
    }
    None
}

/// Criterion 4, as amended: each name of Python's `builtins` is there in a
/// script, or is in the worker's list, never both; reading and calling a
/// name in the list are each answered that it is a built-in this Python does
/// not have, and never that it "is not a tool". A name Monty adds later fails
/// here until the list drops it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exe_004_a_builtin_this_python_lacks_is_said_to_be_one() {
    let missing = missing_builtins();
    let mut problems = Vec::new();
    if missing.is_none() {
        problems.push(format!(
            "no source of the worker keeps a list `{MISSING_LIST}` of the built-ins it lacks"
        ));
    }
    let missing = missing.unwrap_or_default();
    for name in &missing {
        if !BUILTINS.contains(&name.as_str()) {
            problems.push(format!(
                "the worker's list has `{name}`, no name of builtins"
            ));
        }
    }
    let setup = Setup::new();
    let served = setup.serve(true).await;
    for name in BUILTINS {
        let read = served.run(&format!("x = {name}\nprint('read')")).await;
        let there = printed(&read, "read");
        let listed = missing.iter().any(|known| known == name);
        if there {
            if listed {
                problems.push(format!(
                    "`{name}` is there in a script, and in the worker's list"
                ));
            }
            continue;
        }
        if !listed {
            problems.push(format!(
                "`{name}` is not there in a script, nor in the worker's list"
            ));
        }
        let called = served.run(&format!("{name}()")).await;
        for (how, answer) in [("read", &read), ("called", &called)] {
            let says = text(answer);
            let quoted = [format!("`{name}`"), format!("'{name}'")];
            if says.contains("is not a tool")
                || !says.contains("NameError")
                || !quoted.iter().any(|name| says.contains(name.as_str()))
                || !says.contains("built-in")
            {
                problems.push(format!(
                    "`{name}` {how}: not said to be a built-in this Python does not have: \
                     {says:?}"
                ));
            }
        }
    }
    // A `NameError` the script catches stays its own.
    let caught = served
        .run("try:\n    callable\nexcept NameError as error:\n    print(error)")
        .await;
    if !printed(&caught, "name 'callable' is not defined") {
        problems.push(format!(
            "a caught `NameError` was changed: {}",
            text(&caught)
        ));
    }
    // A name outside the list keeps the tool sentence, with its hint when a
    // server has a tool of that name. Without the type checker, which answers
    // a bare tool's name itself; one `serve` for each script.
    for (code, sentence) in [
        (
            "ping(n=1)",
            "`ping` is not a tool this script may call; call it as `svc.ping(...)`",
        ),
        (
            "frobnicate()",
            "`frobnicate` is not a tool this script may call",
        ),
    ] {
        let setup = Setup::new();
        let served = setup.serve(false).await;
        let answer = served.run(code).await;
        let says = text(&answer);
        if !says.contains(sentence) || says.contains("built-in") {
            problems.push(format!(
                "{code}: not the tool sentence {sentence:?}: {says:?}"
            ));
        }
    }
    // A missing built-in that a server has as a tool: a script that calls it
    // bare is told both that it is a built-in this Python does not have, and
    // the call it meant. With the type checker, which lets `help()` through as
    // Python's.
    let setup = Setup::with_tools(&["help"]);
    let served = setup.serve(true).await;
    let says = text(&served.run("help()").await).to_owned();
    if says.contains("is not a tool")
        || !says.contains("NameError")
        || !says.contains("built-in")
        || !says.contains("call it as `svc.help(...)`")
    {
        problems.push(format!(
            "help(), with a tool `help`: not said to be a built-in this Python does not \
             have, with the call it meant, `svc.help(...)`: {says:?}"
        ));
    }
    assert!(
        problems.is_empty(),
        "{} problems: {problems:#?}",
        problems.len()
    );
}
