//! The strings of the protected-path differential (`cargo xtask
//! protected-diff`), which the rows of `protected_today.rs` and the unit
//! rows on the check's count (`src/protected/counted.rs`) read.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The job's seed and batch (`xtask/src/protected_diff.rs` and the defaults
/// of `differential.py`).
const SEED: u64 = 309;
pub const BATCH: u64 = 20_000;

/// Prints `gen`'s strings as the job draws them, one JSON string a line.
const GENERATE: &str = r#"
import json, random, sys
sys.path.insert(0, sys.argv[1])
import differential
seed, cases, batch = int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
total = 0
while total < cases:
    r = random.Random(seed * 1_000_003 + total)
    for _ in range(batch):
        sys.stdout.write(json.dumps(differential.gen(r)) + "\n")
    total += batch
"#;

/// The directory of the differential, `fuzz/rv309b`.
fn differential_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/rv309b")
}

/// `python3` on `PATH`; the row fails when there is none.
fn python3() -> PathBuf {
    std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .map(|dir| dir.join("python3"))
        .find(|path| path.is_file())
        .expect("python3 on PATH")
}

/// The corpus of earlier misses.
pub fn corpus() -> Vec<String> {
    let path = differential_dir().join("misses.jsonl");
    let text = std::fs::read_to_string(&path).expect("the corpus of earlier misses");
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let case: serde_json::Value = serde_json::from_str(line).expect("a JSON line");
            case["case"].as_str().expect("a case").to_owned()
        })
        .collect()
}

/// The fuzz target's seeds (`fuzz/seeds/protected_paths`), as text.
#[allow(
    dead_code,
    reason = "read by the unit rows; the integration rows compile it too"
)]
pub fn seeds() -> Vec<String> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/seeds/protected_paths");
    std::fs::read_dir(dir)
        .expect("the fuzz target's seeds")
        .map(|seed| {
            let text = std::fs::read(seed.expect("a seed").path()).expect("a seed's text");
            String::from_utf8_lossy(&text).into_owned()
        })
        .collect()
}

/// The generator's first `cases` strings at the job's seed.
pub fn generated(cases: u64) -> Vec<String> {
    let out = Command::new(python3())
        .arg("-I")
        .arg("-c")
        .arg(GENERATE)
        .arg(differential_dir())
        .args([SEED, cases, BATCH].map(|n| n.to_string()))
        .stderr(Stdio::inherit())
        .output()
        .expect("python3 runs");
    assert!(out.status.success(), "the generator failed: {}", out.status);
    let strings: Vec<String> = String::from_utf8(out.stdout)
        .expect("UTF-8")
        .lines()
        .map(|line| serde_json::from_str(line).expect("a JSON string"))
        .collect();
    assert_eq!(strings.len() as u64, cases, "the generator's count");
    strings
}
