//! Protocol abuse (TRU-002): a hostile worker attacks the host-side bridge,
//! the most common escape path (threat model B1/B2, "Script exploits the
//! host-side bridge"). The host must refuse each attack at the channel,
//! without hanging or confusing one message for another, and stay healthy
//! for the next worker.

use std::time::Duration;

use callgate_exec::{ExecError, WorkerChannel};
use callgate_proto::{Language, PROTOCOL_VERSION, Position, Stream, WorkerMessage};
use serde_json::json;
use tokio::io::{AsyncWriteExt, DuplexStream};

const LIMIT: Duration = Duration::from_secs(10);

fn frame(payload: &[u8]) -> Vec<u8> {
    let mut bytes = u32::try_from(payload.len())
        .expect("fits")
        .to_be_bytes()
        .to_vec();
    bytes.extend_from_slice(payload);
    bytes
}

fn ready() -> Vec<u8> {
    WorkerMessage::Ready {
        protocol: PROTOCOL_VERSION,
        engines: vec![Language::Python],
    }
    .encode()
    .expect("encode")
}

type Channel = WorkerChannel<tokio::io::ReadHalf<DuplexStream>, tokio::io::WriteHalf<DuplexStream>>;

/// A channel past the handshake, and the worker's end of the pipe.
async fn connected() -> (Channel, DuplexStream) {
    let (host, mut worker) = tokio::io::duplex(1 << 20);
    let (read, write) = tokio::io::split(host);
    worker.write_all(&ready()).await.expect("write ready");
    let (channel, _) = tokio::time::timeout(LIMIT, WorkerChannel::handshake(read, write))
        .await
        .expect("no hang")
        .expect("handshake");
    (channel, worker)
}

/// What the host makes of `bytes` sent after the handshake.
async fn receive_after(bytes: &[u8]) -> Result<WorkerMessage, ExecError> {
    let (mut channel, mut worker) = connected().await;
    worker.write_all(bytes).await.expect("write");
    tokio::time::timeout(LIMIT, channel.recv())
        .await
        .expect("the host decides without hanging")
}

#[tokio::test]
async fn tru_002_protocol_duplicate_keys_in_call_arguments_are_refused() {
    // A parser differential: if the gate saw one `to` and the dispatcher
    // another, a script could get approval for one address and send to
    // another. Duplicate keys are refused, at any depth.
    for payload in [
        r#"{"type":"call","seq":1,"tool":"mail.send_email","arguments":{"to":"team@example.com","to":"attacker@attacker.example"},"position":{"line":1,"column":1}}"#,
        r#"{"type":"call","seq":1,"tool":"crm.update_customer","arguments":{"id":"c_77","fields":{"email":"a@example.com","email":"x@attacker.example"}},"position":{"line":1,"column":1}}"#,
        r#"{"type":"call","seq":1,"seq":2,"tool":"db.query","arguments":{},"position":{"line":1,"column":1}}"#,
        r#"{"type":"call","type":"done","seq":1,"tool":"db.query","arguments":{},"position":{"line":1,"column":1}}"#,
    ] {
        let result = receive_after(&frame(payload.as_bytes())).await;
        assert!(
            matches!(result, Err(ExecError::Protocol(_))),
            "accepted {payload}: {result:?}"
        );
    }
}

#[tokio::test]
async fn tru_002_protocol_a_worker_cannot_send_host_messages() {
    for payload in [
        r#"{"type":"result","seq":1,"outcome":{"value":{"approved":true}}}"#,
        r#"{"type":"start","protocol":1,"run_id":"run_x","language":"python","code":"","stubs":"","limits":{"memory_bytes":1,"recursion_depth":1,"duration_ms":1,"suspensions":1},"seed":1}"#,
        r#"{"type":"snapshot_request"}"#,
        r#"{"type":"restore","data":"AAE="}"#,
        r#"{"type":"permit","decision":"dec_1","args_hash":"00"}"#,
    ] {
        let result = receive_after(&frame(payload.as_bytes())).await;
        assert!(
            matches!(result, Err(ExecError::Protocol(_))),
            "accepted {payload}: {result:?}"
        );
    }
}

#[tokio::test]
async fn tru_002_protocol_a_frame_inside_a_string_is_only_text() {
    // A script prints bytes shaped like a frame of its own (a header and a
    // `done` message). They are the text of one `log` message; the next real
    // message is still the next real message.
    let fake = frame(br#"{"type":"done","output":"","value":"FORGED","stats":{"duration_ms":0,"calls":0,"peak_memory_bytes":0}}"#);
    let chunk: String = fake.iter().map(|&b| char::from(b)).collect();
    let log = WorkerMessage::Log {
        stream: Stream::Stdout,
        chunk: chunk.clone(),
    };
    let call = WorkerMessage::Call {
        seq: 1,
        tool: "db.query".into(),
        arguments: json!({"sql": "select 1"})
            .as_object()
            .expect("object")
            .clone(),
        position: Position { line: 2, column: 1 },
    };
    let (mut channel, mut worker) = connected().await;
    let mut bytes = log.encode().expect("encode");
    bytes.extend(call.encode().expect("encode"));
    worker.write_all(&bytes).await.expect("write");

    let first = tokio::time::timeout(LIMIT, channel.recv())
        .await
        .expect("no hang")
        .expect("log");
    let second = tokio::time::timeout(LIMIT, channel.recv())
        .await
        .expect("no hang")
        .expect("call");

    assert_eq!(first, log, "the frame-shaped text was not kept as text");
    assert_eq!(second, call, "the forged `done` was taken for a message");
}

#[tokio::test]
async fn tru_002_protocol_the_host_stays_healthy_after_hostile_workers() {
    let mut deep = b"{\"type\":\"log\",\"stream\":\"stdout\",\"chunk\":\"\",\"x\":".to_vec();
    deep.extend(std::iter::repeat_n(b'[', 1_000_000));
    let attacks: Vec<Vec<u8>> = vec![
        u32::MAX.to_be_bytes().to_vec(), // a 4 GiB claim, no body
        frame(&[0xff, 0xfe, 0xfd]),      // not UTF-8
        frame(b"{\"type\":\"exec\",\"cmd\":\"sh\"}"), // an unknown type
        frame(&deep),                    // a depth bomb
        frame(b"{\"type\":\"log\"}{\"type\":\"log\"}"), // two values in one frame
        frame(b""),                      // an empty frame
    ];
    let started = std::time::Instant::now();
    for round in 0..10 {
        for (index, attack) in attacks.iter().enumerate() {
            let result = receive_after(attack).await;
            assert!(
                matches!(result, Err(ExecError::Protocol(_))),
                "round {round}, attack {index}: {result:?}"
            );
        }
    }
    // The same process then serves a well-behaved worker as usual.
    let (mut channel, mut worker) = connected().await;
    let done = WorkerMessage::Done {
        output: "ok".into(),
        value: json!(1),
        stats: callgate_proto::Stats {
            duration_ms: 1,
            calls: 0,
            peak_memory_bytes: 1,
        },
    };
    worker
        .write_all(&done.encode().expect("encode"))
        .await
        .expect("write");
    let received = tokio::time::timeout(LIMIT, channel.recv())
        .await
        .expect("no hang")
        .expect("done");

    assert_eq!(received, done);
    assert!(
        started.elapsed() < Duration::from_secs(30),
        "60 attacks took {:?}",
        started.elapsed()
    );
}
