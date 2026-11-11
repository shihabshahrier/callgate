//! The test kit's OTLP collector (JRN-006, #223) decodes what an exporter
//! sends to `/v1/traces`, keeps the raw body and headers, and the hanging
//! one never answers.

use std::time::Duration;

use callgate_testkit::otlp::Collector;
use opentelemetry_proto::tonic::collector::trace::v1::ExportTraceServiceRequest;
use opentelemetry_proto::tonic::common::v1::any_value::Value as Any;
use opentelemetry_proto::tonic::common::v1::{AnyValue, ArrayValue, KeyValue};
use opentelemetry_proto::tonic::trace::v1::{ResourceSpans, ScopeSpans, Span};
use prost::Message as _;
use serde_json::json;

fn attribute(key: &str, value: Any) -> KeyValue {
    KeyValue {
        key: key.to_owned(),
        value: Some(AnyValue { value: Some(value) }),
        ..Default::default()
    }
}

fn request() -> Vec<u8> {
    let run = Span {
        trace_id: vec![0xab; 16],
        span_id: vec![1; 8],
        name: "callgate.run".to_owned(),
        start_time_unix_nano: 1_000,
        end_time_unix_nano: 5_000,
        attributes: vec![attribute(
            "callgate.run.mode",
            Any::StringValue("code".to_owned()),
        )],
        ..Default::default()
    };
    let call = Span {
        trace_id: vec![0xab; 16],
        span_id: vec![2; 8],
        parent_span_id: vec![1; 8],
        name: "callgate.call".to_owned(),
        attributes: vec![
            attribute("callgate.call.seq", Any::IntValue(1)),
            attribute(
                "callgate.decision.rules",
                Any::ArrayValue(ArrayValue {
                    values: vec![AnyValue {
                        value: Some(Any::StringValue("all".to_owned())),
                    }],
                }),
            ),
        ],
        ..Default::default()
    };
    ExportTraceServiceRequest {
        resource_spans: vec![ResourceSpans {
            scope_spans: vec![ScopeSpans {
                spans: vec![run, call],
                ..Default::default()
            }],
            ..Default::default()
        }],
    }
    .encode_to_vec()
}

#[tokio::test]
async fn jrn_006_the_test_collector_decodes_an_export() {
    let collector = Collector::start().await;
    let body = request();
    let answer = reqwest::Client::new()
        .post(format!("{}/v1/traces", collector.endpoint()))
        .header("content-type", "application/x-protobuf")
        .header("x-api-key", "k-1")
        .body(body.clone())
        .send()
        .await
        .expect("post");
    assert!(answer.status().is_success(), "{}", answer.status());

    let spans = collector.spans();
    assert_eq!(spans.len(), 2, "{spans:#?}");
    assert_eq!(spans[0].name, "callgate.run");
    assert_eq!(spans[0].trace_id, "ab".repeat(16));
    assert_eq!(spans[0].parent_span_id, "");
    assert_eq!(
        (spans[0].start_unix_nano, spans[0].end_unix_nano),
        (1_000, 5_000)
    );
    assert_eq!(spans[0].attributes["callgate.run.mode"], json!("code"));
    assert_eq!(spans[1].parent_span_id, spans[0].span_id);
    assert_eq!(spans[1].attributes["callgate.call.seq"], json!(1));
    assert_eq!(
        spans[1].attributes["callgate.decision.rules"],
        json!(["all"])
    );

    let exports = collector.exports();
    assert_eq!(exports.len(), 1);
    assert_eq!(exports[0].body, body);
    assert!(
        exports[0]
            .headers
            .iter()
            .any(|(name, value)| name == "x-api-key" && value == "k-1"),
        "{:?}",
        exports[0].headers
    );
}

#[tokio::test]
async fn jrn_006_the_hanging_collector_never_answers() {
    let collector = Collector::hanging().await;
    let sent = reqwest::Client::new()
        .post(format!("{}/v1/traces", collector.endpoint()))
        .body(request())
        .timeout(Duration::from_millis(500))
        .send()
        .await;
    assert!(sent.is_err(), "it answered: {sent:?}");
    let spans = collector
        .wait_for(Duration::from_secs(5), |spans| spans.len() == 2)
        .await;
    assert_eq!(spans.len(), 2, "it still keeps what it read");
}
