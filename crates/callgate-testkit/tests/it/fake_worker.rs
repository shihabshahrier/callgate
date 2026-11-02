//! The fake worker speaks the sandbox protocol: `ready`, then `done` with
//! the script's code as its output, or a flood of 8 MiB `log` messages.

use std::io::{Read, Write};
use std::process::{Command, Stdio};

use callgate_testkit::fake_worker::install;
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
        json!({"type": "ready", "protocol": 1, "engines": ["python"]})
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
