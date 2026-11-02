//! EXE-001: the host's end of the sandbox protocol over a worker's pipes.
//! The tests play the worker on the other end of an in-process pipe.

use std::time::Duration;

use callgate_exec::{ExecError, WorkerChannel};
use callgate_proto::{
    CallOutcome, HostMessage, Language, Limits, PROTOCOL_VERSION, Position, ProtocolError,
    WorkerMessage, decode_host_message,
};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

const TIMEOUT: Duration = Duration::from_secs(10);

/// The host end (split for the channel) and the worker end of a pipe.
fn pipe() -> (
    tokio::io::ReadHalf<DuplexStream>,
    tokio::io::WriteHalf<DuplexStream>,
    DuplexStream,
) {
    let (host, worker) = tokio::io::duplex(1 << 20);
    let (read, write) = tokio::io::split(host);
    (read, write, worker)
}

fn ready(protocol: u32) -> WorkerMessage {
    WorkerMessage::Ready {
        protocol,
        engines: vec![Language::Python],
    }
}

/// Reads one host message as the worker would.
async fn worker_reads(worker: &mut DuplexStream) -> HostMessage {
    let mut buffer = Vec::new();
    loop {
        if let Some((message, _)) = decode_host_message(&buffer).expect("valid frame from the host")
        {
            return message;
        }
        let mut chunk = [0u8; 4096];
        let n = tokio::time::timeout(TIMEOUT, worker.read(&mut chunk))
            .await
            .expect("the host writes within the timeout")
            .expect("read");
        assert!(n > 0, "the host closed the pipe");
        buffer.extend_from_slice(&chunk[..n]);
    }
}

#[tokio::test]
async fn exe_001_handshake_then_call_and_result() {
    let (read, write, mut worker) = pipe();
    worker
        .write_all(&ready(PROTOCOL_VERSION).encode().expect("encode"))
        .await
        .expect("write");

    let (mut channel, engines) =
        tokio::time::timeout(TIMEOUT, WorkerChannel::handshake(read, write))
            .await
            .expect("no hang")
            .expect("handshake");
    assert_eq!(engines, [Language::Python]);

    let start = HostMessage::Start {
        protocol: PROTOCOL_VERSION,
        run_id: "run_1".into(),
        language: Language::Python,
        code: "tools.github.get_issue(n=7)".into(),
        stubs: String::new(),
        limits: Limits {
            memory_bytes: 1 << 28,
            recursion_depth: 1000,
            duration_ms: 30_000,
            suspensions: 1000,
        },
        seed: 7,
        clock_ms: 1_793_606_400_000,
    };
    channel.send(&start).await.expect("send start");
    assert_eq!(worker_reads(&mut worker).await, start);

    let mut arguments = serde_json::Map::new();
    arguments.insert("n".into(), json!(7));
    let call = WorkerMessage::Call {
        seq: 1,
        tool: "github.get_issue".into(),
        arguments,
        position: Position { line: 1, column: 1 },
    };
    // Written in two pieces: the channel must assemble the frame.
    let bytes = call.encode().expect("encode");
    let (head, tail) = bytes.split_at(3);
    worker.write_all(head).await.expect("write");
    worker.flush().await.expect("flush");
    worker.write_all(tail).await.expect("write");
    let received = tokio::time::timeout(TIMEOUT, channel.recv())
        .await
        .expect("no hang")
        .expect("recv");
    assert_eq!(received, call);

    let result = HostMessage::Result {
        seq: 1,
        outcome: CallOutcome::Value(json!({"number": 7})),
    };
    channel.send(&result).await.expect("send result");
    assert_eq!(worker_reads(&mut worker).await, result);
}

#[tokio::test]
async fn exe_001_handshake_refuses_another_protocol_version() {
    let (read, write, mut worker) = pipe();
    worker
        .write_all(&ready(PROTOCOL_VERSION + 1).encode().expect("encode"))
        .await
        .expect("write");

    let result = tokio::time::timeout(TIMEOUT, WorkerChannel::handshake(read, write))
        .await
        .expect("no hang")
        .map(|(_, engines)| engines);

    assert!(
        matches!(
            result,
            Err(ExecError::Protocol(ProtocolError::VersionMismatch { .. }))
        ),
        "{result:?}"
    );
}

#[tokio::test]
async fn exe_001_handshake_refuses_a_first_message_that_is_not_ready() {
    let (read, write, mut worker) = pipe();
    let log = WorkerMessage::Log {
        stream: callgate_proto::Stream::Stdout,
        chunk: "hello".into(),
    };
    worker
        .write_all(&log.encode().expect("encode"))
        .await
        .expect("write");

    let result = tokio::time::timeout(TIMEOUT, WorkerChannel::handshake(read, write))
        .await
        .expect("no hang");

    assert!(result.is_err());
}

#[tokio::test]
async fn exe_001_oversized_frame_is_refused_without_waiting_for_its_body() {
    let (read, write, mut worker) = pipe();
    worker
        .write_all(&ready(PROTOCOL_VERSION).encode().expect("encode"))
        .await
        .expect("write");
    let (mut channel, _) = WorkerChannel::handshake(read, write)
        .await
        .expect("handshake");

    // A header claiming 4 GiB, and then nothing: the worker keeps the pipe open.
    worker
        .write_all(&u32::MAX.to_be_bytes())
        .await
        .expect("write");
    let result = tokio::time::timeout(TIMEOUT, channel.recv())
        .await
        .expect("refused at once, not after waiting for the body");

    assert!(
        matches!(
            result,
            Err(ExecError::Protocol(ProtocolError::TooLarge { .. }))
        ),
        "{result:?}"
    );
}

#[tokio::test]
async fn exe_001_worker_exit_mid_frame_is_an_error_not_a_hang() {
    let (read, write, mut worker) = pipe();
    worker
        .write_all(&ready(PROTOCOL_VERSION).encode().expect("encode"))
        .await
        .expect("write");
    let (mut channel, _) = WorkerChannel::handshake(read, write)
        .await
        .expect("handshake");

    let bytes = WorkerMessage::Log {
        stream: callgate_proto::Stream::Stdout,
        chunk: "partial".into(),
    }
    .encode()
    .expect("encode");
    worker
        .write_all(&bytes[..bytes.len() - 2])
        .await
        .expect("write");
    drop(worker);

    let result = tokio::time::timeout(TIMEOUT, channel.recv())
        .await
        .expect("no hang");

    assert!(result.is_err(), "{result:?}");
}

#[tokio::test]
async fn exe_001_worker_exit_between_frames_is_closed() {
    let (read, write, mut worker) = pipe();
    worker
        .write_all(&ready(PROTOCOL_VERSION).encode().expect("encode"))
        .await
        .expect("write");
    let (mut channel, _) = WorkerChannel::handshake(read, write)
        .await
        .expect("handshake");
    drop(worker);

    let result = tokio::time::timeout(TIMEOUT, channel.recv())
        .await
        .expect("no hang");

    assert!(matches!(result, Err(ExecError::Closed)), "{result:?}");
}

#[tokio::test]
async fn exe_001_malformed_frame_from_the_worker_is_a_protocol_error() {
    let (read, write, mut worker) = pipe();
    worker
        .write_all(&ready(PROTOCOL_VERSION).encode().expect("encode"))
        .await
        .expect("write");
    let (mut channel, _) = WorkerChannel::handshake(read, write)
        .await
        .expect("handshake");

    let payload = br#"{"type":"exec","cmd":"sh"}"#;
    let mut frame = u32::try_from(payload.len())
        .expect("fits")
        .to_be_bytes()
        .to_vec();
    frame.extend_from_slice(payload);
    worker.write_all(&frame).await.expect("write");

    let result = tokio::time::timeout(TIMEOUT, channel.recv())
        .await
        .expect("no hang");

    assert!(matches!(result, Err(ExecError::Protocol(_))), "{result:?}");
}
