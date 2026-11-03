//! A scripted stand-in for `callgate-worker`, for tests of how the host
//! treats a worker that misbehaves (a compromised worker: threat model A3).
//! It speaks the sandbox protocol (length-prefixed JSON, runtime.md) without
//! an interpreter and without confining itself.
//!
//! The host starts workers with no arguments and an empty environment, so
//! the behaviour comes from the name of the directory the binary sits in
//! (`callgate_testkit::fake_worker::install`):
//!
//! - `log-flood`: a script whose code contains `FLOOD` gets 64 `log`
//!   messages of 8 MiB each (the largest frame), then `done`; any other
//!   script gets `done` with its own code as the output.
//! - `unknown-name`, `bad-seq`, `oversized`, `malformed`: every script gets
//!   one protocol violation, and the worker then waits for the host to end
//!   it: a `call` for a name no stub offers (`evil`, an ESC sequence and 300
//!   `x`), a `call` numbered 7 first, a frame header over the protocol's
//!   limit, or a frame that is not JSON (threat model A3).
//! - `scripted`: for each script, sends the messages in `script.json` next
//!   to the binary, in order, whatever the script's code says. After each
//!   `call` it waits for the host's `result` (or a closed pipe), then goes
//!   on. Last comes `done`, whose output is the results it received, one
//!   JSON line each.
//! - `allowed-probes`: a worker whose sandbox lets everything through. Run
//!   as `callgate-worker probe <name> [port]`, it reports
//!   `{"probe": <name>, "result": "allowed", "errno": null}` for every probe
//!   (runtime.md's probe report). As a worker, each script gets `done` with
//!   its own code as the output.

use std::io::{self, Read, Write};
use std::process::ExitCode;

use serde_json::{Value, json};

/// The largest frame payload the protocol allows (`MAX_MESSAGE_BYTES`).
const MAX_MESSAGE_BYTES: usize = 8 * 1024 * 1024;

/// Room for the `log` message's own JSON around its chunk.
const LOG_OVERHEAD: usize = 64;

fn main() -> ExitCode {
    let mode = std::env::current_exe()
        .ok()
        .and_then(|exe| Some(exe.parent()?.file_name()?.to_string_lossy().into_owned()))
        .unwrap_or_default();
    if !MODES.contains(&mode.as_str()) {
        eprintln!("fake-worker: unknown mode {mode:?}");
        return ExitCode::from(2);
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    if mode == "allowed-probes" && args.first().map(String::as_str) == Some("probe") {
        let name = args.get(1).cloned().unwrap_or_default();
        println!(
            "{}",
            json!({"probe": name, "result": "allowed", "errno": null})
        );
        return ExitCode::SUCCESS;
    }
    match serve(&mode) {
        Ok(()) => ExitCode::SUCCESS,
        // The host closed the pipe or killed the run: nothing more to say.
        Err(_) => ExitCode::from(1),
    }
}

/// The modes, as directory names.
const MODES: [&str; 7] = [
    "log-flood",
    "unknown-name",
    "bad-seq",
    "oversized",
    "malformed",
    "scripted",
    "allowed-probes",
];

fn serve(mode: &str) -> io::Result<()> {
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    send(
        &mut stdout,
        &json!({"type": "ready", "protocol": 1, "engines": ["python"]}),
    )?;
    while let Some(message) = receive(&mut stdin)? {
        if message["type"] != "start" {
            continue;
        }
        let code = message["code"].as_str().unwrap_or_default().to_owned();
        if mode == "scripted" {
            play(&script()?, &mut stdin, &mut stdout)?;
            continue;
        }
        if mode != "log-flood" && mode != "allowed-probes" {
            violate(&mut stdout, mode)?;
            // The host ends the run; wait until it closes the pipe.
            while receive(&mut stdin)?.is_some() {}
            return Ok(());
        }
        if code.contains("FLOOD") {
            let chunk = "x".repeat(MAX_MESSAGE_BYTES - LOG_OVERHEAD);
            for _ in 0..64 {
                send(
                    &mut stdout,
                    &json!({"type": "log", "stream": "stdout", "chunk": chunk}),
                )?;
            }
        }
        send(
            &mut stdout,
            &json!({
                "type": "done",
                "output": format!("{code}\n"),
                "value": null,
                "stats": {"duration_ms": 0, "calls": 0, "peak_memory_bytes": 0}
            }),
        )?;
    }
    Ok(())
}

/// The messages of `script.json` next to the binary.
fn script() -> io::Result<Vec<Value>> {
    let path = std::env::current_exe()?
        .parent()
        .ok_or_else(|| io::Error::other("the binary has no directory"))?
        .join("script.json");
    serde_json::from_slice(&std::fs::read(path)?).map_err(io::Error::other)
}

/// Sends `script`'s messages, waiting for the `result` of each `call`, then
/// `done` with the results as its output.
fn play(script: &[Value], input: &mut impl Read, out: &mut impl Write) -> io::Result<()> {
    let mut results = Vec::new();
    for message in script {
        send(out, message)?;
        if message["type"] == "call" {
            loop {
                match receive(input)? {
                    Some(reply) if reply["type"] == "result" => {
                        results.push(reply);
                        break;
                    }
                    Some(_) => continue,
                    None => return Ok(()),
                }
            }
        }
    }
    let output: String = results.iter().map(|r| format!("{r}\n")).collect();
    send(
        out,
        &json!({
            "type": "done",
            "output": output,
            "value": null,
            "stats": {"duration_ms": 0, "calls": results.len(), "peak_memory_bytes": 0}
        }),
    )
}

/// Breaks the protocol as `mode` says.
fn violate(out: &mut impl Write, mode: &str) -> io::Result<()> {
    let call = |seq: u64, tool: String| {
        json!({
            "type": "call",
            "seq": seq,
            "tool": tool,
            "arguments": {},
            "position": {"line": 1, "column": 1}
        })
    };
    match mode {
        "unknown-name" => send(out, &call(1, format!("evil\u{1b}[31m{}", "x".repeat(300)))),
        "bad-seq" => send(out, &call(7, "repo.list_issues".to_owned())),
        "oversized" => {
            let length = u32::try_from(MAX_MESSAGE_BYTES + 1).map_err(io::Error::other)?;
            out.write_all(&length.to_be_bytes())?;
            out.flush()
        }
        _ => {
            out.write_all(&5u32.to_be_bytes())?;
            out.write_all(b"nope!")?;
            out.flush()
        }
    }
}

fn send(out: &mut impl Write, message: &Value) -> io::Result<()> {
    let payload = serde_json::to_vec(message).map_err(io::Error::other)?;
    let length = u32::try_from(payload.len()).map_err(io::Error::other)?;
    out.write_all(&length.to_be_bytes())?;
    out.write_all(&payload)?;
    out.flush()
}

/// The next message, or `None` when the host closed stdin.
fn receive(input: &mut impl Read) -> io::Result<Option<Value>> {
    let mut header = [0u8; 4];
    match input.read_exact(&mut header) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    }
    let length = u32::from_be_bytes(header) as usize;
    if length > MAX_MESSAGE_BYTES {
        return Err(io::Error::other("frame over the protocol's limit"));
    }
    let mut payload = vec![0u8; length];
    input.read_exact(&mut payload)?;
    serde_json::from_slice(&payload)
        .map(Some)
        .map_err(io::Error::other)
}
