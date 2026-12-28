//! A recorded run read back from a journal's store, so a regression test
//! can be built from a real run (JRN-005 item 5; rulings on #222): its
//! script, the stubs and names it started with, the outcome recorded for
//! each of its calls, and the output it showed. `callgate replay <run>`
//! then gives that output again with no server.

use std::path::Path;

use base64::Engine as _;
use callgate_journal::{EntryKind, JournalReader, ResultKey, STUBS_SEQUENCE};
use serde_json::Value;

/// What a run recorded, opened.
#[derive(Debug, Clone, PartialEq)]
pub struct Recorded {
    /// The run.
    pub run_id: String,
    /// The script it ran, as the journal kept it.
    pub script: String,
    /// The stubs it bound its tools with.
    pub stubs: String,
    /// Each stub's name and the tool it calls (`server.tool`).
    pub names: Vec<(String, String)>,
    /// One per call or `callgate.read_output`, in sequence order: the
    /// outcome the script saw, `{"result": …}` or `{"error": …}`.
    pub results: Vec<Value>,
    /// The output the client was shown.
    pub output: String,
}

impl Recorded {
    /// Run `run_id` of the journal store at `path`, read read-only, its
    /// rows opened with `result_key` (32 bytes, base64), the key the test
    /// home's secrets hold.
    pub async fn from_store(
        path: &Path,
        run_id: &str,
        result_key: &str,
    ) -> Result<Recorded, String> {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(result_key.trim())
            .ok()
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .ok_or("the result key is not 32 bytes, base64")?;
        let key = ResultKey::new(bytes);
        let reader = JournalReader::open(path)
            .await
            .map_err(|error| format!("cannot open {}: {error}", path.display()))?;
        let entries = reader
            .entries(run_id)
            .await
            .map_err(|error| error.to_string())?
            .entries;
        let started = entries
            .iter()
            .find(|entry| entry.kind == EntryKind::RunStarted)
            .ok_or_else(|| format!("run {run_id} has no start"))?;
        let script = started.data["script"]
            .as_str()
            .ok_or_else(|| format!("run {run_id} ran no script"))?
            .to_owned();
        let output = entries
            .iter()
            .rev()
            .find(|entry| entry.kind == EntryKind::RunFinished)
            .and_then(|entry| entry.data["output"].as_str())
            .unwrap_or_default()
            .to_owned();
        let row = |sequence: u64| {
            let reader = &reader;
            async move {
                reader
                    .sealed_result(run_id, sequence)
                    .await
                    .map_err(|error| error.to_string())?
                    .ok_or_else(|| format!("run {run_id} recorded nothing at #{sequence}"))
            }
        };
        let opened = key
            .open_stubs(run_id, &row(STUBS_SEQUENCE).await?)
            .map_err(|error| error.to_string())?;
        let value: Value = serde_json::from_slice(&opened).map_err(|error| error.to_string())?;
        let stubs = value["stubs"].as_str().unwrap_or_default().to_owned();
        let names: Vec<(String, String)> =
            serde_json::from_value(value["names"].clone()).map_err(|error| error.to_string())?;
        let mut sequences: Vec<u64> = entries
            .iter()
            .filter(|entry| matches!(entry.kind, EntryKind::Call | EntryKind::ReadOutput))
            .filter_map(|entry| entry.data["sequence"].as_u64())
            .collect();
        sequences.sort_unstable();
        sequences.dedup();
        let mut results = Vec::with_capacity(sequences.len());
        for sequence in sequences {
            let opened = key
                .open(run_id, sequence, &row(sequence).await?)
                .map_err(|error| error.to_string())?;
            results.push(serde_json::from_slice(&opened).map_err(|error| error.to_string())?);
        }
        Ok(Recorded {
            run_id: run_id.to_owned(),
            script,
            stubs,
            names,
            results,
            output,
        })
    }
}
