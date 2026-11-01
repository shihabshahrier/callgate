//! EXE-001 acceptance: the protocol has a versioned schema.

use callgate_proto::{PROTOCOL_VERSION, protocol_schema};

#[test]
fn exe_001_schema_is_json_schema_and_carries_the_version() {
    let schema = protocol_schema();

    assert_eq!(
        schema["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );
    assert_eq!(schema["x-protocol-version"], PROTOCOL_VERSION);
}

#[test]
fn exe_001_schema_names_every_message_type() {
    let text = protocol_schema().to_string();

    for name in [
        "ready",
        "call",
        "log",
        "snapshot",
        "done",
        "failed",
        "start",
        "result",
        "snapshot_request",
        "restore",
    ] {
        assert!(
            text.contains(&format!("\"{name}\"")),
            "the schema does not mention the message type {name:?}"
        );
    }
}

/// The schema is pinned per protocol version: changing a message without
/// bumping PROTOCOL_VERSION shows up as a diff of this snapshot in review.
#[test]
fn exe_001_schema_snapshot() {
    let schema = serde_json::to_string_pretty(&protocol_schema()).expect("serialize");

    insta::assert_snapshot!(format!("protocol_schema_v{PROTOCOL_VERSION}"), schema);
}
