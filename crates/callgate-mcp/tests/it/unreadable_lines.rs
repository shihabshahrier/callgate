//! #453: a stdio server's lines that callgate cannot read, through the
//! dispatcher.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use callgate_mcp::{Dispatcher, ServerConfig};
use serde_json::json;

use crate::support::{call, permit, within};

/// A `/bin/sh` MCP server in `dir` with one tool, `slow`: a call to it gets
/// one line on stdout that is not JSON, and no answer.
fn logging_server(dir: &Path) -> PathBuf {
    let reply = |result: &str| {
        format!("printf '%s\\n' '{{\"jsonrpc\":\"2.0\",\"id\":'\"$id\"',\"result\":{result}}}'")
    };
    let script = [
        "#!/bin/sh".to_owned(),
        "while read -r line; do".to_owned(),
        r#"  id=$(printf '%s' "$line" | sed -nE 's/^\{"jsonrpc":"2\.0","id":("[^"]*"|[0-9]+).*/\1/p')"#.to_owned(),
        r#"  method=$(printf '%s' "$line" | sed -nE 's/.*"method":"([^"]*)".*/\1/p')"#.to_owned(),
        r#"  [ -z "$id" ] && continue"#.to_owned(),
        r#"  case "$method" in"#.to_owned(),
        format!(
            "    initialize) {} ;;",
            reply(
                r#"{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"logging","version":"1"}}"#
            )
        ),
        format!(
            "    tools/list) {} ;;",
            reply(r#"{"tools":[{"name":"slow","inputSchema":{"type":"object"}}]}"#)
        ),
        r#"    tools/call) printf '%s\n' "svc: working on call $id" ;;"#.to_owned(),
        r#"    *) printf '%s\n' '{"jsonrpc":"2.0","id":'"$id"',"error":{"code":-32601,"message":"Method not found"}}' ;;"#.to_owned(),
        "  esac".to_owned(),
        "done".to_owned(),
        String::new(),
    ]
    .join("\n");
    let path = dir.join("logging-server.sh");
    std::fs::write(&path, script).expect("write the server");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    path
}

/// #453, rule 4 of the architect's 8244720795: the count a `timeout` gives
/// is of the lines callgate could not read between the request's send and
/// its end. Two calls: the first is sent and its server writes a log line;
/// a second later the second is sent and the server writes another. The
/// first waited through two lines, the second through one, and each
/// `timeout` says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_002_a_timeout_counts_the_lines_between_its_send_and_its_end() {
    let dir = tempfile::tempdir().expect("dir");
    let server =
        ServerConfig::stdio("svc", logging_server(dir.path())).timeout(Duration::from_secs(3));
    let dispatcher = Arc::new(Dispatcher::new(vec![server]).expect("a valid config"));
    // Started and listed first: no line comes before the calls.
    let probed = within(dispatcher.probe("svc")).await.expect("started");
    assert_eq!(probed.unreadable_lines, 0);
    let first = tokio::spawn({
        let dispatcher = Arc::clone(&dispatcher);
        async move {
            let call = call("svc.slow", json!({}));
            let permit = permit(&call).await;
            dispatcher.call(permit, call).await
        }
    });
    tokio::time::sleep(Duration::from_secs(1)).await;
    let second = {
        let call = call("svc.slow", json!({}));
        let permit = permit(&call).await;
        within(dispatcher.call(permit, call)).await
    };
    let first = within(first).await.expect("joined");
    let first = first.expect_err("the first call has no answer");
    let second = second.expect_err("the second call has no answer");
    assert_eq!(
        (first.code(), first.unreadable_lines()),
        ("timeout", 2),
        "{first}"
    );
    assert_eq!(
        (second.code(), second.unreadable_lines()),
        ("timeout", 1),
        "{second}"
    );
    within(dispatcher.shutdown()).await;
}

/// #453, criterion 7 of the architect's 8013890575: the `server_messages`
/// fuzz target's `unreadable_*` seeds are its three cases, a byte that is not
/// UTF-8, JSON cut short, and UTF-8 that is not JSON, each after an `id` the
/// scan reads. As a stdio server's line, each is given once, as the answer
/// to the request that waits for its `id`, and rmcp reads no JSON in what
/// passes on.
#[test]
fn tru_002_the_unreadable_seeds_are_given_once_with_their_id() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/seeds/server_messages");
    let mut seen = Vec::new();
    for (seed, id) in [
        ("unreadable_not_utf8", 5),
        ("unreadable_cut_short", 6),
        ("unreadable_not_json", 7),
    ] {
        let mut line = std::fs::read(root.join(seed)).expect("read the seed");
        assert!(
            serde_json::from_slice::<serde_json::Value>(&line).is_err(),
            "{seed}"
        );
        line.push(b'\n');
        let scanned = callgate_mcp::scan_stdio_lines(&line, callgate_mcp::MAX_MESSAGE_BYTES);
        assert!(
            scanned.answers.is_empty() && scanned.refused.is_empty(),
            "{seed}"
        );
        assert_eq!(
            scanned.unreadable,
            [(0, Some(rmcp::model::RequestId::Number(id)))],
            "{seed}"
        );
        let passed = scanned
            .passed
            .strip_suffix(b"\n")
            .unwrap_or(&scanned.passed);
        assert!(
            serde_json::from_slice::<serde_json::Value>(passed).is_err(),
            "{seed}"
        );
        seen.push(seed);
    }
    let mut on_disk: Vec<String> = std::fs::read_dir(&root)
        .expect("seeds")
        .map(|entry| {
            entry
                .expect("seed")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name.starts_with("unreadable_"))
        .collect();
    on_disk.sort();
    seen.sort_unstable();
    assert_eq!(on_disk, seen);
}

/// A `/bin/sh` MCP server in `dir` whose answer to `initialize` is cut
/// short, and which answers nothing more.
fn cut_short_start(dir: &Path) -> PathBuf {
    let script = [
        "#!/bin/sh",
        "while read -r line; do",
        r#"  id=$(printf '%s' "$line" | sed -nE 's/^\{"jsonrpc":"2\.0","id":("[^"]*"|[0-9]+).*/\1/p')"#,
        r#"  [ -z "$id" ] && continue"#,
        r#"  printf '%s\n' '{"jsonrpc":"2.0","id":'"$id"',"result":{"protocolVersion":"2025-11-25","capabilities":'"#,
        "done",
        "",
    ]
    .join("\n");
    let path = dir.join("cut-short-start.sh");
    std::fs::write(&path, script).expect("write the server");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    path
}

/// #453, point 3 of the architect's 8245698866 on #782: an answer to
/// `initialize` callgate cannot read is counted, and the start ends at its
/// `timeout`, saying how many such lines came in that time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tru_002_a_start_that_ends_at_its_timeout_says_how_many_lines_came() {
    let dir = tempfile::tempdir().expect("dir");
    let limit = Duration::from_secs(2);
    let server = ServerConfig::stdio("svc", cut_short_start(dir.path())).timeout(limit);
    let dispatcher = Dispatcher::new(vec![server]).expect("a valid config");
    let error = within(dispatcher.probe("svc"))
        .await
        .expect_err("the start ends at its timeout");
    assert_eq!(error.code(), "server_unavailable", "{error}");
    assert_eq!(error.start_timeout(), Some(limit), "{error}");
    assert_eq!(error.unreadable_lines(), 1, "{error}");
    assert!(
        error
            .message()
            .contains("1 line(s) callgate could not read"),
        "{error}"
    );
    within(dispatcher.shutdown()).await;
}
