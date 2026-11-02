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
    if mode != "log-flood" {
        eprintln!("fake-worker: unknown mode {mode:?}");
        return ExitCode::from(2);
    }
    match serve() {
        Ok(()) => ExitCode::SUCCESS,
        // The host closed the pipe or killed the run: nothing more to say.
        Err(_) => ExitCode::from(1),
    }
}

fn serve() -> io::Result<()> {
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
