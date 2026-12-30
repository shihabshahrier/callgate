//! TRU-003 (#756): the message fuzz targets return for a message callgate
//! refuses after the parse only when it holds what the refusal says. Every
//! committed seed that is so refused holds its cause, and each target has a
//! seed of each reason it can be refused for.

use std::collections::BTreeSet;
use std::path::Path;

use callgate_mcp::{
    Refusal, RefusalStep, parsed_refusal, parsed_refusal_step, refusal_holds, repeated_key,
};
use rmcp::model::{ClientJsonRpcMessage, ServerJsonRpcMessage};

/// Each seed of `target`, as (file name, bytes).
fn seeds(target: &str) -> Vec<(String, Vec<u8>)> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/seeds");
    let mut seeds = Vec::new();
    for entry in std::fs::read_dir(root.join(target)).expect("seeds") {
        let path = entry.expect("seed").path();
        let name = path
            .file_name()
            .expect("name")
            .to_string_lossy()
            .into_owned();
        seeds.push((name, std::fs::read(&path).expect("read")));
    }
    seeds.sort();
    seeds
}

/// The refusal's reason, as a seed's name starts.
fn reason(refusal: &Refusal) -> &'static str {
    match refusal {
        Refusal::NotFinite => "infinite",
        Refusal::PrivateKey(_) => "made_key",
        _ => "another refusal",
    }
}

/// What `target`'s seeds that callgate refuses after the parse are refused
/// for, as (reason, step); each such seed holds its cause, and is named for
/// its reason, and every seed named for one is so refused.
fn refused_seeds(target: &str) -> BTreeSet<(&'static str, RefusalStep)> {
    let mut found = BTreeSet::new();
    for (name, bytes) in seeds(target) {
        if repeated_key(&bytes).is_some() {
            continue;
        }
        let refused = if target == "client_messages" {
            serde_json::from_slice::<ClientJsonRpcMessage>(&bytes)
                .ok()
                .and_then(|message| {
                    let refused = parsed_refusal_step(&message)?;
                    let held =
                        refusal_holds::<ClientJsonRpcMessage>(&bytes, &refused.0, parsed_refusal);
                    Some((held, refused))
                })
        } else {
            serde_json::from_slice::<ServerJsonRpcMessage>(&bytes)
                .ok()
                .and_then(|message| {
                    let refused = parsed_refusal_step(&message)?;
                    let held =
                        refusal_holds::<ServerJsonRpcMessage>(&bytes, &refused.0, parsed_refusal);
                    Some((held, refused))
                })
        };
        let named = ["infinite", "made_key"]
            .into_iter()
            .find(|prefix| name.starts_with(prefix));
        match refused {
            Some((held, (refusal, step))) => {
                assert_eq!(held, Ok(()), "{target}/{name}: {refusal:?} by {step:?}");
                assert_eq!(
                    named,
                    Some(reason(&refusal)),
                    "{target}/{name}: {refusal:?}"
                );
                found.insert((reason(&refusal), step));
            }
            None => assert_eq!(
                named, None,
                "{target}/{name} is not refused after the parse"
            ),
        }
    }
    found
}

/// TRU-003 (#756, criterion 4): every seed of `client_messages` refused
/// after the parse holds its cause, and there is one of each reason. A
/// client sends no request whose params hold a 32-bit float, so its round
/// trip refuses none of them.
#[test]
fn tru_003_the_client_messages_seeds_hold_their_refusals_causes() {
    assert_eq!(
        refused_seeds("client_messages"),
        BTreeSet::from([
            ("infinite", RefusalStep::Walk),
            ("made_key", RefusalStep::Walk)
        ])
    );
}

/// TRU-003 (#756, criterion 4): every seed of `server_messages` refused
/// after the parse holds its cause, and there is one of each reason, a float
/// found by each step among them.
#[test]
fn tru_003_the_server_messages_seeds_hold_their_refusals_causes() {
    assert_eq!(
        refused_seeds("server_messages"),
        BTreeSet::from([
            ("infinite", RefusalStep::Walk),
            ("infinite", RefusalStep::RoundTrip),
            ("made_key", RefusalStep::Walk),
        ])
    );
}
