//! The fake worker speaks the sandbox protocol: `ready`, then `done` with
//! the script's code as its output, or a flood of 8 MiB `log` messages.

use std::io::{Read, Write};
use std::process::{Command, Stdio};

use callgate_testkit::fake_worker::{install, install_scripted, install_scripted_start};
use serde_json::{Value, json};

fn send(input: &mut impl Write, message: &Value) {
    let payload = serde_json::to_vec(message).expect("json");
    input
        .write_all(&u32::try_from(payload.len()).expect("fits").to_be_bytes())
        .expect("write");
    input.write_all(&payload).expect("write");
    input.flush().expect("flush");
}

fn receive(output: &mut impl Read) -> Value {
    let mut header = [0u8; 4];
    output.read_exact(&mut header).expect("a frame header");
    let mut payload = vec![0u8; u32::from_be_bytes(header) as usize];
    output.read_exact(&mut payload).expect("a frame");
    serde_json::from_slice(&payload).expect("JSON")
}

fn start(code: &str) -> Value {
    json!({"type": "start", "protocol": 1, "run_id": "run-1", "language": "python",
           "code": code, "stubs": "", "seed": 0, "clock_ms": 0,
           "limits": {"memory_bytes": 1, "recursion_depth": 1, "duration_ms": 1, "suspensions": 1}})
}

#[test]
fn the_fake_worker_answers_or_floods() {
    let dir = tempfile::tempdir().expect("dir");
    let mut child = Command::new(install("log-flood", dir.path()))
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start the fake worker");
    let mut input = child.stdin.take().expect("stdin");
    let mut output = child.stdout.take().expect("stdout");

    assert_eq!(
        receive(&mut output),
        json!({"type": "ready", "protocol": callgate_proto::PROTOCOL_VERSION, "engines": ["python"]})
    );
    send(&mut input, &start("print('hi')"));
    let done = receive(&mut output);
    assert_eq!(done["type"], "done", "{done}");
    assert_eq!(done["output"], "print('hi')\n");

    send(&mut input, &start("FLOOD"));
    let log = receive(&mut output);
    assert_eq!(log["type"], "log");
    assert!(log["chunk"].as_str().expect("chunk").len() > 8_000_000);
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn the_scripted_fake_worker_sends_its_script_and_reports_the_results() {
    let dir = tempfile::tempdir().expect("dir");
    let call = json!({"type": "call", "seq": 1, "tool": "svc.ping",
                      "arguments": {"n": 1}, "position": {"line": 1, "column": 1}});
    let mut child = Command::new(install_scripted(dir.path(), std::slice::from_ref(&call)))
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start the fake worker");
    let mut input = child.stdin.take().expect("stdin");
    let mut output = child.stdout.take().expect("stdout");

    assert_eq!(receive(&mut output)["type"], "ready");
    send(&mut input, &start("anything"));
    assert_eq!(receive(&mut output), call);
    let result = json!({"type": "result", "seq": 1, "outcome": {"value": "pong"}});
    send(&mut input, &result);
    let done = receive(&mut output);
    assert_eq!(done["type"], "done", "{done}");
    assert_eq!(done["output"], format!("{result}\n"));
    drop(input);
    let _ = child.wait();
}

/// In mode `allowed-probes`, `callgate-worker probe <name> [port]` reports
/// that the sandbox let `<name>` through, in the probe report's format.
#[test]
fn the_allowed_probes_fake_worker_reports_every_probe_allowed() {
    let dir = tempfile::tempdir().expect("dir");
    let worker = callgate_testkit::fake_worker::install("allowed-probes", dir.path());
    for args in [vec!["probe", "exec"], vec!["probe", "connect", "4242"]] {
        let output = std::process::Command::new(&worker)
            .args(&args)
            .output()
            .expect("run the fake worker");
        assert!(output.status.success(), "{args:?}: {output:?}");
        let report: serde_json::Value =
            serde_json::from_slice(&output.stdout).expect("one JSON line");
        assert_eq!(
            report,
            serde_json::json!({
                "probe": args[1], "result": "allowed", "errno": null,
                "stand_in": null, "left_out": null,
            }),
            "{args:?}"
        );
    }
}

/// #201, group 3: on macOS the worker runs under Seatbelt, whose profile
/// lets it read only its own binary (and the system's libraries), so a
/// script in a file beside the binary cannot be read. The scripted fake
/// worker carries its script in its own copy of the binary: its directory
/// holds that binary and nothing else, and it still plays the script.
#[test]
fn exe_002_the_scripted_fake_worker_reads_no_file_beside_its_binary() {
    let dir = tempfile::tempdir().expect("dir");
    let call = json!({"type": "call", "seq": 1, "tool": "svc.ping",
                      "arguments": {}, "position": {"line": 1, "column": 1}});
    let worker = install_scripted(dir.path(), std::slice::from_ref(&call));

    let home = worker.parent().expect("the mode's directory");
    let mut beside: Vec<String> = std::fs::read_dir(home)
        .expect("the mode's directory")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    beside.sort();
    let binary = worker
        .file_name()
        .expect("a file name")
        .to_string_lossy()
        .into_owned();
    assert_eq!(beside, [binary], "files beside the scripted worker");

    let mut child = Command::new(&worker)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("start the fake worker");
    let mut input = child.stdin.take().expect("stdin");
    let mut output = child.stdout.take().expect("stdout");
    assert_eq!(receive(&mut output)["type"], "ready");
    send(&mut input, &start("anything"));
    assert_eq!(receive(&mut output), call, "the script's first message");
    drop(input);
    let _ = child.wait();
}

/// #201, group 2: a compiled worker that writes on its stderr and never
/// gets ready, for the host's stderr redaction tests (the macOS sandbox
/// runs no shell script as a worker). Startup steps run before `ready`.
#[test]
fn crd_003_the_scripted_fake_worker_can_write_stderr_and_exit_before_ready() {
    let dir = tempfile::tempdir().expect("dir");
    let line = format!("worker log: {}", "y".repeat(4_080));
    let worker = install_scripted_start(
        dir.path(),
        &[json!({"stderr": line}), json!({"exit": 3})],
        &[],
    );

    let output = Command::new(&worker)
        .env_clear()
        .stdin(Stdio::null())
        .output()
        .expect("run the fake worker");

    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert_eq!(String::from_utf8_lossy(&output.stderr), format!("{line}\n"));
    assert!(
        output.stdout.is_empty(),
        "it sent something before exiting: {output:?}"
    );
}
