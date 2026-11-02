//! EXE-001: the first message from each side carries the protocol version.

use callgate_proto::{
    HostMessage, Language, Limits, PROTOCOL_VERSION, ProtocolError, Stream, WorkerMessage,
    check_ready, check_start,
};

#[test]
fn exe_001_protocol_version_is_1() {
    assert_eq!(PROTOCOL_VERSION, 1);
}

#[test]
fn exe_001_ready_with_this_version_is_accepted() {
    let ready = WorkerMessage::Ready {
        protocol: PROTOCOL_VERSION,
        engines: vec![Language::Python],
    };

    assert!(check_ready(&ready).is_ok());
}

#[test]
fn exe_001_ready_with_another_version_is_refused() {
    for other in [0, PROTOCOL_VERSION + 1, u32::MAX] {
        let ready = WorkerMessage::Ready {
            protocol: other,
            engines: vec![Language::Python],
        };

        assert!(
            matches!(
                check_ready(&ready),
                Err(ProtocolError::VersionMismatch { .. })
            ),
            "version {other}"
        );
    }
}

#[test]
fn exe_001_first_worker_message_must_be_ready() {
    let log = WorkerMessage::Log {
        stream: Stream::Stdout,
        chunk: "early output".into(),
    };

    assert!(check_ready(&log).is_err());
}

fn start(protocol: u32) -> HostMessage {
    HostMessage::Start {
        protocol,
        run_id: "run_1".into(),
        language: Language::Python,
        code: "1".into(),
        stubs: String::new(),
        limits: Limits {
            memory_bytes: 1 << 28,
            recursion_depth: 1000,
            duration_ms: 30_000,
            suspensions: 1000,
        },
        seed: 1,
        clock_ms: 0,
    }
}

#[test]
fn exe_001_worker_checks_the_version_in_start() {
    assert!(check_start(&start(PROTOCOL_VERSION)).is_ok());
    assert!(matches!(
        check_start(&start(PROTOCOL_VERSION + 1)),
        Err(ProtocolError::VersionMismatch { .. })
    ));
    assert!(check_start(&HostMessage::SnapshotRequest).is_err());
}
