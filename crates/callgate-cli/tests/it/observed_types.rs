//! TYP-004 (#230): observed output types. For a tool without an
//! `outputSchema`, callgate infers a type from the results it receives,
//! merges it across samples, keeps it in the store keyed by the tool's pin,
//! and shows it in the stub as observed. It never keeps a value and never
//! blocks a run.
//!
//! The rulings on #230 the tests follow:
//! - **OQ1:** the class comment is `# observed from N results; may be
//!   incomplete`.
//! - **Criterion 1, as ruled:** a field in every sample is required, in two
//!   or more is `NotRequired`, and in one is absent (a key needs 2 samples).
//! - **OQ2 and item 2:** a level with more than 50 distinct keys, or with a
//!   key over 64 characters or holding a control or format character, is
//!   `dict[str, T]`.
//! - **OQ3:** the store, keyed by the tool's pin hash: kept across restarts,
//!   reset when the pin changes.
//! - **Item 3:** every successful result is a sample, from scripts,
//!   `call_tool` and passthrough, after redaction and normalization.
//! - **Item 4:** merging is order-independent, across processes too; unions
//!   are sorted by type name, `None` last.
//! - **Item 5:** at most 500 fields per tool and depth 16; past them, `Any`.

use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{Client, Revision};
use rmcp::RoleClient;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::IntoTransport;
use rmcp::transport::async_rw::TransportAdapterAsyncRW;
use serde_json::{Map, Value, json};
use tokio::process::{Child, Command};

const LIMIT: Duration = Duration::from_secs(60);
const OBSERVED: &str = "results; may be incomplete";
/// A value no stub, store row or log may hold (criterion 5).
const CANARY: &str = "value-CANARY-typ004-5be1";
/// A key that appears in one sample only, so it is never in a type.
const ONCE_KEY: &str = "once_CANARY_key";
/// `svc`'s credential: a loaded secret.
const TOKEN: &str = "svc-token-typ-004-71c9";

/// The three samples of criterion 1.
fn three() -> Vec<Value> {
    vec![
        json!({"id": 1, "name": CANARY, "pair": 10, ONCE_KEY: "x"}),
        json!({"id": 2, "name": "b", "pair": 20}),
        json!({"id": 3, "name": "c"}),
    ]
}

/// A tool definition without `outputSchema`.
fn tool(name: &str) -> Value {
    json!({"name": name, "description": format!("The {name} tool."),
           "inputSchema": {"type": "object"}})
}

/// `svc` whose `shape` answers `samples` in order (the last repeats), with
/// `extra_tools` and `extra_responses`.
fn scenario(samples: &[Value], extra_tools: &[Value], extra_responses: Value) -> Scenario {
    let sequence: Vec<Value> = samples.iter().map(|s| json!({"json": s})).collect();
    let mut tools = vec![tool("shape")];
    tools.extend_from_slice(extra_tools);
    let mut responses = Map::new();
    responses.insert("shape".into(), json!({"sequence": sequence}));
    if let Value::Object(more) = extra_responses {
        responses.extend(more);
    }
    Scenario::from_json(&json!({"name": "svc", "tools": tools, "responses": responses}).to_string())
        .expect("a valid scenario")
}

struct Setup {
    dir: tempfile::TempDir,
    mocks: Vec<StdioMock>,
}

impl Setup {
    fn new(mode: &str, scenario: &Scenario) -> Setup {
        let setup = Setup {
            dir: tempfile::tempdir().expect("dir"),
            mocks: Vec::new(),
        };
        let mut setup = setup;
        setup.use_server(mode, scenario);
        setup
    }

    /// Points `[server.svc]` at a new process of `scenario`, keeping the
    /// store; the lock pins its tools.
    fn use_server(&mut self, mode: &str, scenario: &Scenario) {
        let mock = StdioMock::new(scenario);
        let config = format!(
            "version = 1\n\n[expose]\nmode = {mode:?}\n\n[journal]\nstore = {journal:?}\n\n\
             [secrets]\nbackend = \"env\"\n\n\
             [server.svc]\ncommand = {:?}\nargs = {:?}\nenv = {{ TOKEN = \"secret:svc-token\" }}\n\n\
             [[rule]]\nid = \"all\"\nverdict = \"allow\"\n",
            mock.program().display().to_string(),
            mock.args(),
            journal = format!("sqlite:{}", self.path().join("journal.db").display()),
        );
        callgate_testkit::home::write_config(&self.path().join("callgate.toml"), &config);
        self.mocks.push(mock);
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    async fn serve(&self) -> (Child, Client) {
        let dir = self.path();
        let mut child = Command::new(env!("CARGO_BIN_EXE_callgate"))
            .args(["serve", "--stdio"])
            .current_dir(dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", dir)
            .env("TMPDIR", dir)
            .env("XDG_CONFIG_HOME", dir.join(".config"))
            .env("XDG_DATA_HOME", dir.join(".local/share"))
            .env(
                "CALLGATE_SECRET_CALLGATE_JOURNAL_MAC",
                "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
            )
            .env("CALLGATE_SECRET_SVC_TOKEN", TOKEN)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(std::fs::File::create(dir.join("serve.stderr")).expect("stderr"))
            .kill_on_drop(true)
            .spawn()
            .expect("start callgate serve");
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
        (child, client)
    }

    /// Every byte callgate wrote: the store's files and `serve`'s log.
    fn written(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        for entry in std::fs::read_dir(self.path()).expect("dir").flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.starts_with("journal.db") || name == "serve.stderr" {
                bytes.extend(std::fs::read(entry.path()).unwrap_or_default());
            }
        }
        bytes
    }
}

async fn stop(mut child: Child, client: Client) {
    drop(client);
    if tokio::time::timeout(LIMIT, child.wait()).await.is_err() {
        let _ = child.start_kill();
        let _ = child.wait().await;
    }
}

async fn call(client: &Client, tool: &str, arguments: Value) -> Value {
    let Value::Object(arguments) = arguments else {
        panic!("arguments must be an object")
    };
    let answer = tokio::time::timeout(
        LIMIT,
        client.call_tool(CallToolRequestParams::new(tool.to_owned()).with_arguments(arguments)),
    )
    .await
    .unwrap_or_else(|_| panic!("{tool}: no answer in time"))
    .unwrap_or_else(|e| panic!("{tool}: {e}"));
    serde_json::to_value(answer).expect("json")
}

fn text(answer: &Value) -> String {
    answer["content"]
        .as_array()
        .map(|blocks| {
            blocks
                .iter()
                .filter_map(|b| b["text"].as_str())
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default()
}

/// Calls `svc.shape` `n` times in one script: its output.
async fn sample(client: &Client, n: usize) -> String {
    let code = format!("for i in range({n}):\n    print(svc.shape())\n");
    let answer = call(client, "execute_code", json!({"code": code})).await;
    assert_ne!(answer["isError"], json!(true), "{answer}");
    answer["structuredContent"]["output"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// Calls `svc.shape` `n` times in one script that prints nothing, so no
/// result's value reaches the journal through the run's output.
async fn sample_quietly(client: &Client, n: usize) {
    let code = format!("for i in range({n}):\n    svc.shape()\n");
    let answer = call(client, "execute_code", json!({"code": code})).await;
    assert_ne!(answer["isError"], json!(true), "{answer}");
}

/// `get_tool` of `svc.<name>`: the stub.
async fn stub(client: &Client, name: &str) -> String {
    let answer = call(client, "get_tool", json!({"name": format!("svc.{name}")})).await;
    assert_ne!(answer["isError"], json!(true), "{answer}");
    text(&answer)
}

/// The observed class of `stub`: its line and the field lines after it.
fn observed_class(stub: &str) -> String {
    let mut lines = stub.lines().skip_while(|line| !line.contains(OBSERVED));
    let Some(first) = lines.next() else {
        panic!("no observed type in the stub:\n{stub}")
    };
    std::iter::once(first)
        .chain(lines.take_while(|line| line.starts_with("    ")))
        .collect::<Vec<_>>()
        .join("\n")
}

// --- criteria 1, 2 and 5 ----------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_004_three_results_give_an_observed_type() {
    // Criterion 1 as ruled: `id` and `name` in all three are required,
    // `pair` in two is `NotRequired`, and the key in one is absent.
    // Criterion 2: marked observed with its count, in `get_tool` and in
    // `search_tools` with `detail = "full"`. Criterion 5: no value is kept.
    let setup = Setup::new("code", &scenario(&three(), &[], json!({})));
    let (child, client) = setup.serve().await;
    // The journal keeps a run's output as shown, so a printed canary would
    // be in the store whatever the types keep: the script prints nothing.
    sample_quietly(&client, 3).await;
    let stubbed = stub(&client, "shape").await;
    let class = observed_class(&stubbed);
    assert!(
        class.contains("observed from 3 results; may be incomplete"),
        "{class}"
    );
    assert!(class.contains("id: int"), "{class}");
    assert!(class.contains("name: str"), "{class}");
    assert!(class.contains("pair: NotRequired[int]"), "{class}");
    assert!(
        !stubbed.contains(ONCE_KEY),
        "a key from one sample: {stubbed}"
    );
    insta::assert_snapshot!("typ_004_observed_stub", stubbed);

    let found = call(
        &client,
        "search_tools",
        json!({"query": "shape", "detail": "full"}),
    )
    .await;
    assert!(
        text(&found).contains("observed from 3 results; may be incomplete"),
        "{found}"
    );
    stop(child, client).await;
    assert!(!stubbed.contains(CANARY) && !text(&found).contains(CANARY));
    let written = setup.written();
    for kept in [CANARY, ONCE_KEY] {
        assert!(
            !written.windows(kept.len()).any(|w| w == kept.as_bytes()),
            "{kept} was written to the store or the log"
        );
    }
}

// --- criterion 3 -------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_004_a_declared_output_schema_is_kept() {
    let declared = json!({"name": "declared", "description": "Declared.",
        "inputSchema": {"type": "object"},
        "outputSchema": {"type": "object", "properties": {"total": {"type": "integer"}},
                         "required": ["total"]}});
    let setup = Setup::new(
        "code",
        &scenario(
            &three(),
            &[declared],
            json!({"declared": {"result": {"content": [], "structuredContent": {"total": 1, "extra": "x"}}}}),
        ),
    );
    let (child, client) = setup.serve().await;
    let code = "for i in range(3):\n    print(svc.declared())\n";
    let ran = call(&client, "execute_code", json!({"code": code})).await;
    assert_ne!(ran["isError"], json!(true), "{ran}");
    let stubbed = stub(&client, "declared").await;
    stop(child, client).await;
    assert!(!stubbed.contains(OBSERVED), "{stubbed}");
    assert!(
        stubbed.contains("total: int") && !stubbed.contains("extra"),
        "{stubbed}"
    );
}

// --- criterion 4 -------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_004_another_shape_is_returned_as_it_is_and_updates_the_type() {
    // A fourth result whose `id` is a string reaches the script unchanged,
    // and the type becomes `int | str` (sorted by name) over 4 results.
    let mut samples = three();
    samples.push(json!({"id": "abc", "name": "d", "pair": 1}));
    let setup = Setup::new("code", &scenario(&samples, &[], json!({})));
    let (child, client) = setup.serve().await;
    let output = sample(&client, 4).await;
    assert!(output.contains("abc"), "{output}");
    let class = observed_class(&stub(&client, "shape").await);
    stop(child, client).await;
    assert!(class.contains("observed from 4 results"), "{class}");
    assert!(class.contains("id: int | str"), "{class}");
}

// --- criterion 6 and item 3 -----------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_004_samples_are_successful_results_after_redaction_and_normalization() {
    // `isError` results are no samples; text holding JSON is sampled as
    // the parsed object (TYP-003); a key holding a loaded secret is
    // redacted before it is sampled, so the secret is in no stub. Every
    // path samples: a script, `call_tool`.
    let tools = [tool("broken"), tool("jsontext"), tool("keyed")];
    let secret_key = format!("k_{TOKEN}");
    let setup = Setup::new(
        "code",
        &scenario(
            &three(),
            &tools,
            json!({
                "broken": {"sequence": [{"tool_error": "nope"}, {"json": {"ok": true}},
                                        {"json": {"ok": false}}]},
                "jsontext": {"text": "{\"a\": 1, \"b\": \"x\"}"},
                "keyed": {"json": {secret_key.clone(): 1, "plain": 2}}
            }),
        ),
    );
    let (child, client) = setup.serve().await;
    let script = "for i in range(3):\n    try:\n        svc.broken()\n    except Exception:\n        pass\n\
                  for i in range(2):\n    svc.keyed()\n";
    let ran = call(&client, "execute_code", json!({"code": script})).await;
    assert_ne!(ran["isError"], json!(true), "{ran}");
    for _ in 0..2 {
        let direct = call(
            &client,
            "call_tool",
            json!({"tool": "svc.jsontext", "arguments": {}}),
        )
        .await;
        assert_ne!(direct["isError"], json!(true), "{direct}");
    }
    let broken = observed_class(&stub(&client, "broken").await);
    let jsontext = observed_class(&stub(&client, "jsontext").await);
    let keyed = stub(&client, "keyed").await;
    stop(child, client).await;
    assert!(broken.contains("observed from 2 results"), "{broken}");
    assert!(jsontext.contains("observed from 2 results"), "{jsontext}");
    assert!(
        jsontext.contains("a: int") && jsontext.contains("b: str"),
        "{jsontext}"
    );
    assert!(
        keyed.contains(OBSERVED) && keyed.contains("plain"),
        "{keyed}"
    );
    assert!(!keyed.contains(TOKEN), "the secret is in a stub: {keyed}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_004_passthrough_results_are_samples_too() {
    let setup = Setup::new("passthrough", &scenario(&three(), &[], json!({})));
    let (child, client) = setup.serve().await;
    for _ in 0..3 {
        let answer = call(&client, "svc__shape", json!({})).await;
        assert_ne!(answer["isError"], json!(true), "{answer}");
    }
    stop(child, client).await;
    let mut setup = setup;
    setup.use_server("code", &scenario(&three(), &[], json!({})));
    let (child, client) = setup.serve().await;
    let class = observed_class(&stub(&client, "shape").await);
    stop(child, client).await;
    assert!(class.contains("observed from 3 results"), "{class}");
}

// --- criterion 7, item 2 ---------------------------------------------------------------------

/// The observed stub of `svc.shape` after two samples of `result`.
async fn stub_of_twice(result: Value) -> String {
    let setup = Setup::new("code", &scenario(&[result.clone(), result], &[], json!({})));
    let (child, client) = setup.serve().await;
    sample(&client, 2).await;
    let stubbed = stub(&client, "shape").await;
    stop(child, client).await;
    stubbed
}

fn keys(n: usize, prefix: &str) -> Value {
    Value::Object(
        (0..n)
            .map(|i| (format!("{prefix}{i:03}"), json!(i)))
            .collect(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_004_a_level_with_more_than_50_keys_is_a_dict() {
    let fifty = stub_of_twice(keys(50, "k")).await;
    assert!(fifty.contains("k049: int"), "{fifty}");
    let fifty_one = stub_of_twice(keys(51, "k")).await;
    assert!(fifty_one.contains("dict[str, int]"), "{fifty_one}");
    assert!(!fifty_one.contains("k050"), "{fifty_one}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_004_a_long_or_unprintable_key_makes_its_level_a_dict() {
    let sixty_four = "k".repeat(64);
    let at_bound = stub_of_twice(json!({sixty_four.clone(): 1, "plain": 2})).await;
    assert!(at_bound.contains(&sixty_four), "{at_bound}");
    for (what, key) in [
        ("65 characters", "k".repeat(65)),
        ("a control character", "bell\u{7}key".to_owned()),
        ("a format character", "zero\u{200b}width".to_owned()),
    ] {
        let stubbed = stub_of_twice(json!({key.clone(): 1, "plain": 2})).await;
        assert!(stubbed.contains("dict[str, int]"), "{what}: {stubbed}");
        assert!(!stubbed.contains(&key), "{what}: {stubbed}");
        assert!(
            !stubbed.contains('\u{7}') && !stubbed.contains('\u{200b}'),
            "{what}"
        );
    }
    // A key that is no identifier, but short and printable, uses the
    // functional `TypedDict` form.
    let dashed = stub_of_twice(json!({"first-name": "a", "plain": 2})).await;
    assert!(
        dashed.contains("TypedDict(") && dashed.contains("\"first-name\""),
        "{dashed}"
    );
}

// --- criterion 9, item 5 ---------------------------------------------------------------------

/// A result nested `depth` objects deep.
fn nested(depth: usize) -> Value {
    (0..depth).fold(json!({"leaf": 1}), |inner, _| json!({"next": inner}))
}

/// `objects` objects of `leaves` leaves each: `objects * (leaves + 1)` keys.
fn wide(objects: usize, leaves: usize) -> Value {
    Value::Object(
        (0..objects)
            .map(|i| (format!("o{i}"), keys(leaves, &format!("o{i}_"))))
            .collect(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_004_observed_keys_that_are_not_identifiers_use_the_functional_form() {
    // Criterion 7 (interface.md, "Script stubs"): keys that are not
    // identifiers (a hyphen, a Python keyword, a quote) make the observed
    // class use the functional form, each key a string literal, escaped, so
    // what a server names its keys cannot break out of the stub.
    let sample = |n: i64| json!({"first-name": "a", "class": n, "say \"hi\"": true, "id": n});
    let setup = Setup::new("code", &scenario(&[sample(1), sample(2)], &[], json!({})));
    let (child, client) = setup.serve().await;
    sample_quietly(&client, 2).await;
    let stubbed = stub(&client, "shape").await;
    stop(child, client).await;
    assert!(stubbed.contains(OBSERVED), "{stubbed}");
    assert!(
        stubbed.contains("TypedDict(\""),
        "not the functional form: {stubbed}"
    );
    for field in [
        r#""first-name": str"#,
        r#""class": int"#,
        r#""say \"hi\"": bool"#,
        r#""id": int"#,
    ] {
        assert!(stubbed.contains(field), "{field}: {stubbed}");
    }
    assert!(
        !stubbed
            .lines()
            .any(|line| line.trim_start().starts_with("class:")),
        "a keyword as an attribute: {stubbed}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_004_types_are_bounded_in_fields_and_depth() {
    // Depth 16, as the stub rule: past it, `Any`.
    let deep = stub_of_twice(nested(15)).await;
    assert!(deep.contains("leaf: int"), "{deep}");
    let deeper = stub_of_twice(nested(17)).await;
    assert!(!deeper.contains("leaf"), "{deeper}");
    // A field typed `Any`: every stub imports `Any`, so the name alone
    // proves nothing (H8 of the architect's review of #278).
    assert!(deeper.contains(": Any"), "{deeper}");
    // 500 fields: 10 objects of 49 leaves. One leaf more is past the bound:
    // the rest is `Any`, and the type says so.
    let at_bound = stub_of_twice(wide(10, 49)).await;
    assert!(at_bound.contains("o9_048: int"), "{at_bound}");
    let past = stub_of_twice({
        let mut value = wide(10, 49);
        value["o9"]["o9_049"] = json!(1);
        value
    })
    .await;
    let bound = past
        .lines()
        .find(|line| line.contains("past the 500-field bound"))
        .unwrap_or_default();
    assert!(
        bound.contains("Any"),
        "the type does not say the rest is `Any`:\n{past}"
    );
}

// --- OQ3, criterion 8 and item 4: the store ---------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_004_the_type_is_kept_across_restarts_and_processes_in_any_order() {
    // One project samples s1, s2, s3 in one process. Another samples s3 in
    // one process and s1, s2 in a later one, against the same store. Both
    // show the same observed class (OQ3, item 4).
    let [s1, s2, s3]: [Value; 3] = three().try_into().expect("three");
    let one = Setup::new(
        "code",
        &scenario(&[s1.clone(), s2.clone(), s3.clone()], &[], json!({})),
    );
    let (child, client) = one.serve().await;
    sample(&client, 3).await;
    let single = observed_class(&stub(&client, "shape").await);
    stop(child, client).await;

    let mut two = Setup::new("code", &scenario(&[s3], &[], json!({})));
    let (child, client) = two.serve().await;
    sample(&client, 1).await;
    stop(child, client).await;
    two.use_server("code", &scenario(&[s1, s2], &[], json!({})));
    let (child, client) = two.serve().await;
    sample(&client, 2).await;
    let split = observed_class(&stub(&client, "shape").await);
    stop(child, client).await;
    assert_eq!(single, split);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_004_a_key_seen_once_in_each_of_two_processes_is_promoted() {
    // The architect's test on #230 (the ruling on builder 3's item 1): two
    // `serve` processes on one store, alive at once, each see `TWICE` in one
    // result. After the first, the key is pending and its text is in no
    // file; after the second, it has been seen twice, so a third process
    // shows it as a field of the observed type.
    const TWICE: &str = "twice_CANARY_key_typ004";
    let mut setup = Setup::new(
        "code",
        &scenario(&[json!({"id": 1, TWICE: "a"})], &[], json!({})),
    );
    let (child_a, client_a) = setup.serve().await;
    setup.use_server(
        "code",
        &scenario(&[json!({"id": 2, TWICE: "b"})], &[], json!({})),
    );
    let (child_b, client_b) = setup.serve().await;

    sample_quietly(&client_a, 1).await;
    stop(child_a, client_a).await;
    let written = setup.written();
    assert!(
        !written.windows(TWICE.len()).any(|w| w == TWICE.as_bytes()),
        "a key seen once was written as text"
    );

    sample_quietly(&client_b, 1).await;
    stop(child_b, client_b).await;

    let (child, client) = setup.serve().await;
    let class = observed_class(&stub(&client, "shape").await);
    stop(child, client).await;
    assert!(class.contains("observed from 2 results"), "{class}");
    assert!(class.contains("id: int"), "{class}");
    assert!(
        class.contains(&format!("{TWICE}: str")),
        "the key seen once in each process is not a field: {class}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_004_a_change_of_pin_resets_the_observed_type() {
    // Criterion 8: `shape` changes its description, so its pin changes;
    // once accepted, its observed type starts again from nothing.
    let mut setup = Setup::new("code", &scenario(&three(), &[], json!({})));
    let (child, client) = setup.serve().await;
    sample(&client, 3).await;
    assert!(stub(&client, "shape").await.contains(OBSERVED));
    stop(child, client).await;

    let changed = {
        let mut changed_tool = tool("shape");
        changed_tool["description"] = json!("The shape tool, changed.");
        let sequence: Vec<Value> = three().iter().map(|s| json!({"json": s})).collect();
        Scenario::from_json(
            &json!({"name": "svc", "tools": [changed_tool],
                    "responses": {"shape": {"sequence": sequence}}})
            .to_string(),
        )
        .expect("a valid scenario")
    };
    // Keep the old lock, so the changed definition is not pinned.
    let lock = std::fs::read(setup.path().join("callgate.lock")).expect("lock");
    setup.use_server("code", &changed);
    std::fs::write(setup.path().join("callgate.lock"), lock).expect("restore the lock");
    let env = [
        ("CALLGATE_SECRET_SVC_TOKEN", TOKEN),
        (
            "CALLGATE_SECRET_CALLGATE_JOURNAL_MAC",
            "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
        ),
    ];
    // `tools accept` pins what a listing recorded as pending (CON-004), so
    // the changed definition is listed first.
    let listed =
        crate::support::callgate_with_env(setup.path(), setup.path(), &env, &["tools", "list"]);
    assert_eq!(listed.code, Some(0), "{}", listed.stderr);
    let accepted = crate::support::callgate_with_env(
        setup.path(),
        setup.path(),
        &env,
        &["tools", "accept", "svc.shape"],
    );
    assert_eq!(accepted.code, Some(0), "{}", accepted.stderr);
    let (child, client) = setup.serve().await;
    let stubbed = stub(&client, "shape").await;
    stop(child, client).await;
    assert!(!stubbed.contains(OBSERVED), "{stubbed}");
}

// --- the architect's review of #278: H1, H3, H4 -----------------------------------------------

/// Whether `bytes` hold `needle`.
fn holds(bytes: &[u8], needle: &str) -> bool {
    bytes.windows(needle.len()).any(|w| w == needle.as_bytes())
}

/// Whether Python compiles `source` (`python3` on `PATH`).
fn python_compiles(source: &str) -> Result<(), String> {
    let dir = tempfile::tempdir().expect("dir");
    let file = dir.path().join("stub.py");
    std::fs::write(&file, source).expect("write");
    let out = std::process::Command::new("python3")
        .args([
            "-I",
            "-c",
            "import sys; compile(open(sys.argv[1]).read(), sys.argv[1], 'exec')",
        ])
        .arg(&file)
        .output()
        .expect("python3 on PATH");
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).into_owned())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_004_a_key_from_one_result_reaches_no_stub_and_no_store() {
    // H1 (criterion 1, ruling 2 on #230): a key needs two results, not two
    // objects. A pivot-table result has the same customer key in two of
    // its rows: after that one result, the key is in neither the stub nor
    // any store file, in plain text.
    const PRIVATE: &str = "alice.CANARY@corp.example";
    let pivot = json!([{"date": "d1", PRIVATE: 3}, {"date": "d2", PRIVATE: 4}]);
    let setup = Setup::new("code", &scenario(&[pivot], &[], json!({})));
    let (child, client) = setup.serve().await;
    sample_quietly(&client, 1).await;
    let stubbed = stub(&client, "shape").await;
    stop(child, client).await;
    assert!(
        !stubbed.contains(PRIVATE),
        "one result put the key in the stub:\n{stubbed}"
    );
    assert!(
        !holds(&setup.written(), PRIVATE),
        "one result put the key in a store file or the log"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_004_a_secret_in_a_key_is_redacted_before_it_is_stored() {
    // H4: a key holding a loaded secret is redacted before the sample is
    // stored, not only when the stub is shown. No store file, and not the
    // log, holds the secret.
    let keyed = json!({format!("k_{TOKEN}"): 1, "plain": 2});
    let setup = Setup::new("code", &scenario(&[keyed], &[], json!({})));
    let (child, client) = setup.serve().await;
    sample_quietly(&client, 2).await;
    let stubbed = stub(&client, "shape").await;
    stop(child, client).await;
    assert!(stubbed.contains("plain"), "{stubbed}");
    assert!(!stubbed.contains(TOKEN), "{stubbed}");
    assert!(
        !holds(&setup.written(), TOKEN),
        "the secret is in a store file or the log"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_004_a_debug_name_still_gives_a_stub_python_compiles() {
    // H3: `__debug__` is no assignment target in Python. An observed key, a
    // parameter and a declared output property named so each still give a
    // stub that Python compiles.
    let observed = stub_of_twice(json!({"__debug__": 1, "b": 2})).await;
    if let Err(error) = python_compiles(&observed) {
        panic!("an observed key `__debug__`:\n{error}\n{observed}");
    }

    let declared = json!({
        "name": "debugged", "description": "The debugged tool.",
        "inputSchema": {"type": "object", "properties": {"__debug__": {"type": "integer"}}},
        "outputSchema": {"type": "object", "properties": {"__debug__": {"type": "integer"}}}
    });
    let setup = Setup::new(
        "code",
        &scenario(
            &[json!({"a": 1})],
            &[declared],
            json!({"debugged": {"json": {"__debug__": 1}}}),
        ),
    );
    let (child, client) = setup.serve().await;
    let stubbed = stub(&client, "debugged").await;
    stop(child, client).await;
    if let Err(error) = python_compiles(&stubbed) {
        panic!("a parameter and a declared property `__debug__`:\n{error}\n{stubbed}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn typ_004_a_result_cut_to_result_kb_is_no_sample() {
    // Builder 3's 28ca173, with DAT-002: a direct result larger than
    // `[limits] result_kb` reaches the client cut, and a cut result is not
    // what the tool returns, so it is no sample. Three direct calls, each
    // answered with 3 KB against `result_kb = 1`: no observed type. The
    // same three answers in a script, which DAT-002 does not cut, give one.
    let big = |id: u64| json!({"id": id, "body": "x".repeat(3000), "tag": "t"});
    let results = [big(1), big(2), big(3)];
    let setup = Setup::new("code", &scenario(&results, &[], json!({})));
    let path = setup.path().join("callgate.toml");
    let config = std::fs::read_to_string(&path)
        .expect("config")
        .replace("[server.svc]", "[limits]\nresult_kb = 1\n\n[server.svc]");
    callgate_testkit::home::write_config(&path, &config);
    let (child, client) = setup.serve().await;
    for _ in 0..3 {
        let answer = call(
            &client,
            "call_tool",
            json!({"tool": "svc.shape", "arguments": {}}),
        )
        .await;
        assert_ne!(answer["isError"], json!(true), "{answer}");
        assert!(
            answer.to_string().contains("truncated"),
            "the direct result was not cut: {answer}"
        );
    }
    let stubbed = stub(&client, "shape").await;
    sample_quietly(&client, 3).await;
    let after_script = stub(&client, "shape").await;
    stop(child, client).await;
    assert!(
        !stubbed.contains(OBSERVED),
        "cut results taught a type:\n{stubbed}"
    );
    assert!(after_script.contains(OBSERVED), "{after_script}");
}
