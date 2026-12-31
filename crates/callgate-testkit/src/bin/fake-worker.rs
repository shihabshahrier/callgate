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
//! - `scripted`: takes the steps appended to its own binary
//!   (`install_scripted`, `install_scripted_start`, `SCRIPT_MARKER`), read
//!   from its own executable, which a sandbox lets a worker read; it opens
//!   no other file. A step is a protocol message, sent; `{"stderr": line}`,
//!   written to stderr with a `\n`; `{"together": [messages]}`, sent in one
//!   write of at most 512 bytes, waiting for no `result`; or `{"exit": code}`, which ends the
//!   process. The `startup` steps run before `ready`. Then, for each
//!   script, it takes the `messages` steps in order, whatever the script's
//!   code says. After each
//!   `call` it waits for the host's `result` (or a closed pipe), then goes
//!   on; after a `calls` batch (EXE-006) it waits for one `result` per call
//!   in it. Last comes `done`, whose output is the results it received, one
//!   JSON line each, in the order they came.
//! - `abort`: a script whose code contains `ABORT` ends the worker by
//!   `std::process::abort` (SIGABRT): a worker that dies by a signal, as a
//!   stack overflow kills one (#495). Any other script gets `done` with its
//!   own code as the output.
//! - `allowed-probes`: a worker whose sandbox lets everything through. Run
//!   as `callgate-worker probe <name> [port]`, it reports
//!   `{"probe": <name>, "result": "allowed", "errno": null, "stand_in": null,
//!   "left_out": null}` for every probe (runtime.md's probe report). As a worker, each script gets `done` with
//!   its own code as the output.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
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
            json!({
                "probe": name, "result": "allowed", "errno": null,
                "stand_in": null, "left_out": null,
            })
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
const MODES: [&str; 8] = [
    "log-flood",
    "unknown-name",
    "bad-seq",
    "oversized",
    "malformed",
    "scripted",
    "allowed-probes",
    "abort",
];

fn serve(mode: &str) -> io::Result<()> {
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    if mode == "scripted" {
        for step in &script()?.startup {
            take(step, &mut stdout)?;
        }
    }
    send(
        &mut stdout,
        &json!({"type": "ready", "protocol": callgate_proto::PROTOCOL_VERSION,
                "engines": ["python"]}),
    )?;
    while let Some(message) = receive(&mut stdin)? {
        if message["type"] != "start" {
            continue;
        }
        let code = message["code"].as_str().unwrap_or_default().to_owned();
        if mode == "scripted" {
            play(&script()?.messages, &mut stdin, &mut stdout)?;
            continue;
        }
        if mode == "abort" && code.contains("ABORT") {
            stdout.flush()?;
            std::process::abort();
        }
        if mode != "log-flood" && mode != "allowed-probes" && mode != "abort" {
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

/// The trailer `callgate_testkit::fake_worker::install_scripted` appends
/// (`SCRIPT_MARKER` there): the script as JSON, its length as a
/// little-endian `u64`, then this marker.
const SCRIPT_MARKER: &[u8; 8] = b"CGSCRIPT";

/// A scripted worker's steps: before `ready`, and for each script.
#[derive(serde::Deserialize)]
struct Script {
    startup: Vec<Value>,
    messages: Vec<Value>,
}

/// One step that is not a `call`: a protocol message is sent, or several
/// `together`, a `stderr` line written, an `exit` taken.
fn take(step: &Value, out: &mut impl Write) -> io::Result<()> {
    if let Some(line) = step.get("stderr").and_then(Value::as_str) {
        let mut err = io::stderr().lock();
        err.write_all(line.as_bytes())?;
        err.write_all(b"\n")?;
        return err.flush();
    }
    if let Some(code) = step.get("exit").and_then(Value::as_i64) {
        out.flush()?;
        std::process::exit(i32::try_from(code).unwrap_or(1));
    }
    if let Some(messages) = step.get("together").and_then(Value::as_array) {
        return send_together(out, messages);
    }
    send(out, step)
}

/// The steps appended to this binary, read from its own executable.
fn script() -> io::Result<Script> {
    let mut binary = File::open(std::env::current_exe()?)?;
    let end = binary.seek(SeekFrom::End(0))?;
    let mut trailer = [0u8; 16];
    if end < 16 {
        return Err(io::Error::other("no script appended to this binary"));
    }
    binary.seek(SeekFrom::Start(end - 16))?;
    binary.read_exact(&mut trailer)?;
    let (length, marker) = trailer.split_at(8);
    if marker != SCRIPT_MARKER {
        return Err(io::Error::other("no script appended to this binary"));
    }
    let length = u64::from_le_bytes(length.try_into().map_err(io::Error::other)?);
    let start = (end - 16)
        .checked_sub(length)
        .ok_or_else(|| io::Error::other("the script's length is past the binary's start"))?;
    binary.seek(SeekFrom::Start(start))?;
    let mut script = vec![0u8; usize::try_from(length).map_err(io::Error::other)?];
    binary.read_exact(&mut script)?;
    serde_json::from_slice(&script).map_err(io::Error::other)
}

/// Takes `script`'s steps, waiting for the `result` of each `call`, then
/// sends `done` with the results as its output. A step `{"end": true}`
/// ends the script there, with no `done`: a run the worker ended with the
/// step before it, a `failed`, as a real worker does.
fn play(script: &[Value], input: &mut impl Read, out: &mut impl Write) -> io::Result<()> {
    let mut results = Vec::new();
    for message in script {
        if message.get("end") == Some(&Value::Bool(true)) {
            return out.flush();
        }
        take(message, out)?;
        let awaited = match message["type"].as_str() {
            Some("call") => 1,
            Some("calls") => message["calls"].as_array().map_or(0, Vec::len),
            _ => 0,
        };
        let mut received = 0;
        while received < awaited {
            match receive(input)? {
                Some(reply) if reply["type"] == "result" => {
                    results.push(reply);
                    received += 1;
                }
                Some(_) => continue,
                None => return Ok(()),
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
    out.write_all(&frame(message)?)?;
    out.flush()
}

/// The most bytes a `together` step may send, its frames' lengths among
/// them: what every system writes to a pipe whole, `PIPE_BUF` on macOS (512;
/// 4,096 on Linux). A reader can find a longer write in parts.
const MAX_TOGETHER_BYTES: usize = 512;

/// Sends `messages` in one write to the host, so a read that finds the first
/// finds them all. More than [`MAX_TOGETHER_BYTES`] in all is refused. Standard output is written line by line, so a `\n` among
/// the bytes, which only a frame's length can hold, would make two writes:
/// refused, so that a test with such a length never passes by luck.
fn send_together(out: &mut impl Write, messages: &[Value]) -> io::Result<()> {
    let frames: Vec<u8> = messages
        .iter()
        .map(frame)
        .collect::<io::Result<Vec<_>>>()?
        .concat();
    if frames.len() > MAX_TOGETHER_BYTES || frames.contains(&b'\n') {
        return Err(io::Error::other("these messages do not go in one write"));
    }
    out.write_all(&frames)?;
    out.flush()
}

/// `message` as the protocol frames it.
fn frame(message: &Value) -> io::Result<Vec<u8>> {
    let payload = serde_json::to_vec(message).map_err(io::Error::other)?;
    let length = u32::try_from(payload.len()).map_err(io::Error::other)?;
    Ok([&length.to_be_bytes()[..], &payload].concat())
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

#[cfg(test)]
mod tests {
    use super::*;

    /// #784: `together` sends what a pipe hands over whole, on every system,
    /// and refuses anything longer, or that would go out in two writes.
    #[test]
    fn exe_002_messages_sent_together_fit_one_write() {
        // Two frames of a JSON string: 4 bytes of length and 2 quotes each.
        let of = |first: usize, second: usize| {
            let mut out = Vec::new();
            let messages = [json!("x".repeat(first)), json!("y".repeat(second))];
            let sent = send_together(&mut out, &messages);
            (sent.is_ok(), out.len())
        };
        assert_eq!(of(250, 250), (true, 512), "at the bound");
        assert_eq!(of(250, 251), (false, 0), "one byte over it");
        assert_eq!(of(8, 100), (false, 0), "a length that is a newline");
    }
}
