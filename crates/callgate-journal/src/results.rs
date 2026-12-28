//! Recorded results, sealed (JRN-004; data.md, "Recorded results"; ruling 1
//! on #221). The values resume and replay serve are not in the journal: they
//! live in the store's `results` table, one row per call, each sealed with
//! XChaCha20-Poly1305 under the result key, the secret
//! `callgate.result-key`. The associated data is a domain tag for the kind
//! of row, the run id and the sequence, so a changed row, or a row moved to
//! another call, does not open. Deleting the key makes every row unreadable,
//! which is how recorded results are erased.

use std::fmt;

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};

/// The secret that holds the result key: 32 random bytes, base64.
pub const RESULT_KEY_SECRET: &str = "callgate.result-key";

/// The most bytes one recorded result may hold: the 16 MiB message bound.
pub const MAX_RESULT_BYTES: usize = 16 * 1024 * 1024;

/// The bytes of an XChaCha20-Poly1305 nonce, which a sealed row starts with.
pub(crate) const NONCE_BYTES: usize = 24;

/// The domain tag of a call's result row, the first part of its associated
/// data. Other kinds of row (a run's stubs, a suspended run's state) get
/// tags of their own.
const RESULT_TAG: &[u8] = b"callgate.result.v1";

/// The domain tag of a run's stubs row (JRN-005, OQ1 on #222).
const STUBS_TAG: &[u8] = b"callgate.stubs.v1";

/// The sequence a run's stubs are kept under in the `results` table: 0,
/// which no call has (calls count from 1). Its own domain tag keeps it from
/// opening as a call's result, or a result from opening as stubs.
pub const STUBS_SEQUENCE: u64 = 0;

/// The `results` table (data.md, "Recorded results"): one sealed row per
/// call, by run and sequence. A row, once stored, is never changed; only
/// retention (JRN-007) removes rows.
pub(crate) const SCHEMA: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS results (
        run_id   TEXT    NOT NULL,
        sequence INTEGER NOT NULL,
        sealed   BLOB    NOT NULL,
        PRIMARY KEY (run_id, sequence)
    )",
    "CREATE TRIGGER IF NOT EXISTS results_no_update
        BEFORE UPDATE ON results
        BEGIN SELECT RAISE(ABORT, 'recorded results are never changed'); END",
];

/// One row of the `results` table: call `sequence` of run `run_id`, its
/// outcome sealed by [`ResultKey::seal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedResult {
    /// The run.
    pub run_id: String,
    /// The call's sequence in the run.
    pub sequence: u64,
    /// The nonce, then the ciphertext and its tag.
    pub sealed: Vec<u8>,
}

/// The result key: what seals and opens recorded results. It keeps only the
/// cipher, which clears its key when dropped, and never shows it.
pub struct ResultKey {
    cipher: XChaCha20Poly1305,
}

impl fmt::Debug for ResultKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ResultKey(..)")
    }
}

/// Why a result was not sealed or did not open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResultError {
    /// The result is larger than [`MAX_RESULT_BYTES`].
    TooLarge {
        /// The run.
        run_id: String,
        /// The call's sequence in the run.
        sequence: u64,
        /// Its size.
        bytes: usize,
    },
    /// The operating system gave no randomness for a nonce.
    Randomness(String),
    /// The row does not open: it was changed, moved from another call, or
    /// sealed under another key.
    DoesNotOpen {
        /// The run.
        run_id: String,
        /// The call's sequence in the run.
        sequence: u64,
    },
}

impl fmt::Display for ResultError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ResultError::TooLarge {
                run_id,
                sequence,
                bytes,
            } => write!(
                f,
                "the result of call #{sequence} of run {run_id} is {bytes} bytes, more than \
                 the {MAX_RESULT_BYTES} a recorded result may hold"
            ),
            ResultError::Randomness(error) => {
                write!(f, "no randomness for a recorded result's nonce: {error}")
            }
            ResultError::DoesNotOpen { run_id, sequence } => write!(
                f,
                "the recorded result of call #{sequence} of run {run_id} does not open: it was \
                 changed, moved from another call, or sealed under another `{RESULT_KEY_SECRET}`"
            ),
        }
    }
}

impl std::error::Error for ResultError {}

impl ResultKey {
    /// The key from its 32 bytes.
    pub fn new(bytes: [u8; 32]) -> Self {
        ResultKey {
            cipher: XChaCha20Poly1305::new(&Key::from(bytes)),
        }
    }

    /// The cipher, for the other kinds of sealed row (a suspended run's
    /// state).
    pub(crate) fn cipher(&self) -> &XChaCha20Poly1305 {
        &self.cipher
    }

    /// `result`, the outcome of call `sequence` of run `run_id`, sealed: a
    /// fresh nonce, then the ciphertext and its tag.
    pub fn seal(&self, run_id: &str, sequence: u64, result: &[u8]) -> Result<Vec<u8>, ResultError> {
        self.seal_row(RESULT_TAG, run_id, sequence, result)
    }

    /// The result `row` holds, if it is the one sealed for call `sequence` of
    /// run `run_id` under this key.
    pub fn open(&self, run_id: &str, sequence: u64, row: &[u8]) -> Result<Vec<u8>, ResultError> {
        self.open_row(RESULT_TAG, run_id, sequence, row)
    }

    /// `stubs`, the stubs and names run `run_id` started with, sealed as
    /// its stubs row (JRN-005, OQ1 on #222), under [`STUBS_SEQUENCE`].
    pub fn seal_stubs(&self, run_id: &str, stubs: &[u8]) -> Result<Vec<u8>, ResultError> {
        self.seal_row(STUBS_TAG, run_id, STUBS_SEQUENCE, stubs)
    }

    /// The stubs `row` holds, if it is run `run_id`'s stubs row sealed
    /// under this key.
    pub fn open_stubs(&self, run_id: &str, row: &[u8]) -> Result<Vec<u8>, ResultError> {
        self.open_row(STUBS_TAG, run_id, STUBS_SEQUENCE, row)
    }

    /// `bytes`, sealed as a row of kind `tag` for `sequence` of `run_id`.
    fn seal_row(
        &self,
        tag: &[u8],
        run_id: &str,
        sequence: u64,
        result: &[u8],
    ) -> Result<Vec<u8>, ResultError> {
        if result.len() > MAX_RESULT_BYTES {
            return Err(ResultError::TooLarge {
                run_id: run_id.to_owned(),
                sequence,
                bytes: result.len(),
            });
        }
        let mut nonce = [0u8; NONCE_BYTES];
        getrandom::fill(&mut nonce).map_err(|e| ResultError::Randomness(e.to_string()))?;
        let aad = associated_data(tag, run_id, sequence);
        let sealed = self
            .cipher
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: result,
                    aad: &aad,
                },
            )
            // Encryption fails only past the cipher's message limit (256 GiB),
            // far beyond `MAX_RESULT_BYTES`.
            .map_err(|_| ResultError::TooLarge {
                run_id: run_id.to_owned(),
                sequence,
                bytes: result.len(),
            })?;
        let mut row = Vec::with_capacity(NONCE_BYTES + sealed.len());
        row.extend_from_slice(&nonce);
        row.extend_from_slice(&sealed);
        Ok(row)
    }

    /// What `row` holds, if it is the row of kind `tag` sealed for
    /// `sequence` of run `run_id` under this key.
    fn open_row(
        &self,
        tag: &[u8],
        run_id: &str,
        sequence: u64,
        row: &[u8],
    ) -> Result<Vec<u8>, ResultError> {
        let does_not_open = || ResultError::DoesNotOpen {
            run_id: run_id.to_owned(),
            sequence,
        };
        let (nonce, sealed) = row
            .split_first_chunk::<NONCE_BYTES>()
            .ok_or_else(does_not_open)?;
        let aad = associated_data(tag, run_id, sequence);
        self.cipher
            .decrypt(
                &XNonce::from(*nonce),
                Payload {
                    msg: sealed,
                    aad: &aad,
                },
            )
            .map_err(|_| does_not_open())
    }
}

/// The associated data of a row: its domain tag, then the run id and the
/// sequence, each with a fixed-size length or width, so no two (tag, run,
/// sequence) give the same bytes.
fn associated_data(tag: &[u8], run_id: &str, sequence: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(tag.len() + 1 + 8 + run_id.len() + 8);
    aad.extend_from_slice(tag);
    aad.push(0);
    aad.extend_from_slice(&(run_id.len() as u64).to_be_bytes());
    aad.extend_from_slice(run_id.as_bytes());
    aad.extend_from_slice(&sequence.to_be_bytes());
    aad
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = *b"jrn-004-result-key-for-the-tests";

    #[test]
    fn jrn_004_a_sealed_result_opens_as_it_was() {
        let key = ResultKey::new(KEY);
        let result = br#"{"content":[{"type":"text","text":"RESULT-CANARY"}]}"#;
        let row = key.seal("run_1", 3, result).expect("seals");
        assert_eq!(key.open("run_1", 3, &row).expect("opens"), result);
        assert!(
            !row.windows(13).any(|w| w == b"RESULT-CANARY"),
            "the value is in the row unsealed"
        );
        let empty = key.seal("run_1", 4, b"").expect("seals");
        assert_eq!(key.open("run_1", 4, &empty).expect("opens"), b"");
    }

    #[test]
    fn jrn_004_each_seal_has_a_fresh_nonce() {
        let key = ResultKey::new(KEY);
        let first = key.seal("run_1", 1, b"same").expect("seals");
        let second = key.seal("run_1", 1, b"same").expect("seals");
        assert_ne!(first[..NONCE_BYTES], second[..NONCE_BYTES]);
        assert_ne!(first, second);
    }

    /// Ruling 3 on #221: a flipped bit, a row moved to another call and a
    /// changed key each make the row not open, with an error naming the run
    /// and the sequence.
    #[test]
    fn jrn_004_a_changed_moved_or_rekeyed_row_does_not_open() {
        let key = ResultKey::new(KEY);
        let row = key.seal("run_1", 3, b"the answer").expect("seals");
        let refused = |run: &str, sequence: u64, row: &[u8], key: &ResultKey| {
            let error = key.open(run, sequence, row).expect_err("does not open");
            assert_eq!(
                error,
                ResultError::DoesNotOpen {
                    run_id: run.to_owned(),
                    sequence
                }
            );
            let text = error.to_string();
            assert!(
                text.contains(run) && text.contains(&format!("#{sequence}")),
                "{text}"
            );
        };
        for bit in 0..row.len() * 8 {
            let mut flipped = row.clone();
            flipped[bit / 8] ^= 1 << (bit % 8);
            refused("run_1", 3, &flipped, &key);
        }
        refused("run_1", 4, &row, &key);
        refused("run_2", 3, &row, &key);
        refused("run_", 13, &row, &key);
        refused("run_1", 3, &row, &ResultKey::new([7; 32]));
        refused("run_1", 3, &row[..row.len() - 1], &key);
        refused("run_1", 3, &row[..NONCE_BYTES - 1], &key);
        refused("run_1", 3, &[], &key);
    }

    #[test]
    fn jrn_004_a_result_past_the_message_bound_is_not_sealed() {
        let key = ResultKey::new(KEY);
        let large = vec![b'x'; MAX_RESULT_BYTES + 1];
        let error = key.seal("run_1", 1, &large).expect_err("too large");
        assert!(matches!(error, ResultError::TooLarge { bytes, .. } if bytes == large.len()));
        assert!(key.seal("run_1", 1, &large[1..]).is_ok());
    }

    #[test]
    fn jrn_004_the_result_key_is_never_shown() {
        assert_eq!(format!("{:?}", ResultKey::new(KEY)), "ResultKey(..)");
    }

    #[test]
    fn jrn_004_associated_data_tells_runs_and_sequences_apart() {
        assert_ne!(
            associated_data(RESULT_TAG, "run_1", 23),
            associated_data(RESULT_TAG, "run_12", 3)
        );
        assert_ne!(
            associated_data(RESULT_TAG, "run_1", 3),
            associated_data(b"callgate.stubs.v1", "run_1", 3)
        );
    }
}
