//! The test-home helper (`callgate_testkit::home`, #206 ruling 4): the lock
//! it writes beside a config pins exactly what each mock lists, in the
//! format proposed on #224, and its secrets helpers give what callgate's
//! `file` backend reads.

use std::collections::BTreeSet;

use callgate_testkit::home::{self, LOCK_FILE, PINNED_KEYS};
use callgate_testkit::stdio::{Scenario, StdioMock};
use callgate_testkit::{GeneratedTools, MockServer, MockTool};
use rmcp::model::Tool;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn server_entry(name: &str, mock: &StdioMock) -> String {
    format!(
        "[server.{name}]\ncommand = {:?}\nargs = {:?}\n\n",
        mock.program().display().to_string(),
        mock.args()
    )
}

fn read_lock(dir: &std::path::Path) -> Value {
    let text = std::fs::read_to_string(dir.join(LOCK_FILE)).expect("read the lock");
    assert!(
        text.ends_with("}\n"),
        "the lock ends with one newline: {text:?}"
    );
    serde_json::from_str(&text).expect("the lock is JSON")
}

fn sha256_hex(text: &str) -> String {
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn tool(value: Value) -> Tool {
    serde_json::from_value(value).expect("a tool definition")
}

#[test]
fn con_004_the_test_home_lock_pins_every_tool_of_each_mock() {
    let repo = StdioMock::new(&Scenario::builtin("repo"));
    let crm = StdioMock::new(&Scenario::builtin("crm"));
    let dir = tempfile::tempdir().expect("temp dir");
    let config = format!(
        "version = 1\n\n{}{}[server.other]\ncommand = \"sleep\"\nargs = [\"30\"]\n",
        server_entry("repo", &repo),
        server_entry("crm", &crm)
    );
    let path = dir.path().join("callgate.toml");
    home::write_config(&path, &config);

    assert_eq!(std::fs::read_to_string(&path).expect("read"), config);
    let lock = read_lock(dir.path());
    assert_eq!(lock["version"], json!(1), "{lock}");
    let tools = lock["tools"].as_object().expect("`tools` is an object");
    let mut expected = BTreeSet::new();
    for (server, scenario) in [("repo", "repo"), ("crm", "crm")] {
        for listed in Scenario::builtin(scenario).tools {
            expected.insert(format!(
                "{server}.{}",
                listed["name"].as_str().expect("a name")
            ));
        }
    }
    let names: BTreeSet<String> = tools.keys().cloned().collect();
    assert_eq!(names, expected, "one entry per mock tool, none for `other`");

    for (name, entry) in tools {
        let keys: BTreeSet<&str> = entry
            .as_object()
            .expect("an entry is an object")
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(keys, BTreeSet::from(["pin", "tool"]), "{name}: {entry}");
        let pinned = entry["tool"].as_object().expect("`tool` is an object");
        assert!(
            pinned.keys().all(|key| PINNED_KEYS.contains(&key.as_str())),
            "{name}: only pinned keys: {entry}"
        );
        assert_eq!(
            entry["tool"]["name"].as_str(),
            name.split_once('.').map(|(_, tool)| tool),
            "{name}"
        );
        let canonical = callgate_gate::canonical_json(&entry["tool"]);
        assert_eq!(
            entry["pin"],
            json!(sha256_hex(&canonical)),
            "{name}: the pin is the SHA-256 of the canonical tool"
        );
    }
}

#[test]
fn con_004_a_pin_changes_with_any_pinned_key_and_nothing_else() {
    let base = json!({
        "name": "get_weather",
        "description": "Weather for a city.",
        "inputSchema": {"type": "object", "properties": {"city": {"type": "string", "default": null}}},
    });
    let pin = home::pin(&tool(base.clone()));
    assert_eq!(pin.len(), 64, "{pin}");
    assert!(
        pin.chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
        "{pin}"
    );

    let reordered = json!({
        "inputSchema": {"properties": {"city": {"default": null, "type": "string"}}, "type": "object"},
        "description": "Weather for a city.",
        "name": "get_weather",
    });
    assert_eq!(
        home::pin(&tool(reordered)),
        pin,
        "key order changes nothing"
    );

    let mut meta = base.clone();
    meta["_meta"] = json!({"note": "not pinned"});
    assert_eq!(home::pin(&tool(meta)), pin, "`_meta` is not pinned");

    for (key, value) in [
        ("description", json!("Weather for a city!")),
        ("title", json!("Weather")),
        ("inputSchema", json!({"type": "object"})),
        ("outputSchema", json!({"type": "object"})),
        ("annotations", json!({"readOnlyHint": true})),
    ] {
        let mut changed = base.clone();
        changed[key] = value;
        assert_ne!(
            home::pin(&tool(changed)),
            pin,
            "a change to `{key}` changes the pin"
        );
    }
}

#[test]
fn con_004_the_test_home_lock_pins_mocks_reached_by_url_and_generated_tools() {
    let web = MockServer::builder("web")
        .tool(MockTool::new("fetch").description("Fetch a page."))
        .generated_tools(GeneratedTools {
            count: 3,
            description_bytes: 4,
        })
        .build();
    // A stdio mock serving over HTTP, as a process (`--http`).
    let mail = StdioMock::new(&Scenario::builtin("mail"));
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("callgate.toml");
    home::write_config_with(
        &path,
        "version = 1\n\n[server.web]\nurl = \"http://127.0.0.1:1/mcp\"\n\n\
         [server.mail]\nurl = \"http://127.0.0.1:2/mcp\"\n",
        &[
            ("web", &web),
            ("mail", &mail),
            ("absent", &Scenario::builtin("crm")),
        ],
    );

    let lock = read_lock(dir.path());
    let names: Vec<&String> = lock["tools"].as_object().expect("tools").keys().collect();
    assert_eq!(
        names,
        [
            "mail.list_inbox",
            "mail.read_email",
            "mail.send_email",
            "web.fetch",
            "web.gen_00001",
            "web.gen_00002",
            "web.gen_00003"
        ],
        "{lock}"
    );
    assert_eq!(
        web.listed_tools().len(),
        4,
        "the server's own tool, then the generated ones"
    );
}

#[test]
fn con_004_the_test_home_writes_no_lock_without_a_mock() {
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("callgate.toml");
    for config in [
        "version = 1\n",
        "version = 1\n\n[server.other]\ncommand = \"sleep\"\nargs = [\"30\"]\n",
        "version = 1\n\n[server.remote]\nurl = \"https://example.test/mcp\"\n",
        "version = \n[server.broken\n",
    ] {
        home::write_config(&path, config);
        assert_eq!(std::fs::read_to_string(&path).expect("read"), config);
        assert!(
            !dir.path().join(LOCK_FILE).exists(),
            "no lock for {config:?}"
        );
    }
}

#[test]
fn crd_001_test_home_keys_are_32_bytes_and_differ_by_label() {
    use base64::Engine as _;
    let decode = |key: &str| {
        base64::engine::general_purpose::STANDARD
            .decode(key)
            .expect("base64")
    };
    let a = home::key("callgate.journal-mac");
    assert_eq!(decode(&a).len(), 32);
    assert_eq!(
        home::key("callgate.journal-mac"),
        a,
        "the same label gives the same key"
    );
    assert_ne!(
        home::key("callgate.result-key"),
        a,
        "another label, another key"
    );
}

#[test]
fn crd_001_test_home_secrets_file_holds_each_value_exactly() {
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("secrets.toml");
    let tricky = "a\"b\\c\td\u{1b}e\u{7f}f\ng é";
    home::write_secrets_file(
        &path,
        &[("svc-token", tricky), ("callgate.journal-mac", "abc=")],
    );

    let text = std::fs::read_to_string(&path).expect("read");
    let table = toml::de::DeTable::parse(&text).expect("secrets.toml is TOML");
    let value = |name: &str| match table.get_ref().get(name).map(|v| v.get_ref()) {
        Some(toml::de::DeValue::String(value)) => value.to_string(),
        other => panic!("{name}: {other:?}"),
    };
    assert_eq!(value("svc-token"), tricky);
    assert_eq!(value("callgate.journal-mac"), "abc=");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&path).expect("stat").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "readable only by its owner");
    }
}
