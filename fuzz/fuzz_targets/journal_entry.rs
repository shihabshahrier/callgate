//! fuzzes: callgate_journal::EntryText
//!
//! JRN-001 (#425): an entry's stored text comes from a file others may have
//! written. Invariants, on any bytes:
//!
//! - Text that is read back is byte for byte the canonical text of the
//!   value it is read as, so no two texts are read as one value, and it
//!   repeats no key, as an independent reading finds them.
//! - What callgate writes for a value, whatever text the value came in, is
//!   read back as that text's value: an honest entry is never refused. The
//!   one exception is a value with an object that holds serde_json's own
//!   key for numbers, which the writer refuses to store (#588 has the rule
//!   for it at every edge).
#![no_main]

use std::collections::HashSet;
use std::fmt;

use callgate_gate::canonical_json;
use callgate_journal::EntryText;
use libfuzzer_sys::fuzz_target;
use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};

/// Fails on a value that repeats a key in one of its objects.
struct NoRepeats;

impl<'de> DeserializeSeed<'de> for NoRepeats {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(NoRepeats)
    }
}

impl<'de> Visitor<'de> for NoRepeats {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }
    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element_seed(NoRepeats)?.is_some() {}
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut keys = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            assert!(keys.insert(key), "an entry that repeats a key was read");
            map.next_value_seed(NoRepeats)?;
        }
        Ok(())
    }
}

/// Whether an object in `value` holds the key serde_json writes its own
/// numbers under.
fn has_number_key(value: &serde_json::Value) -> bool {
    match value {
        serde_json::Value::Array(items) => items.iter().any(has_number_key),
        serde_json::Value::Object(map) => {
            map.contains_key("$serde_json::private::Number") || map.values().any(has_number_key)
        }
        _ => false,
    }
}

fuzz_target!(|text: &str| {
    if let Ok(value) = EntryText::parse(text).map(EntryText::into_data) {
        assert_eq!(canonical_json(&value), text, "read as another text's value");
        let _ = NoRepeats.deserialize(&mut serde_json::Deserializer::from_str(text));
    }
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(text) {
        let written = canonical_json(&value);
        match EntryText::parse(&written).map(EntryText::into_data) {
            Ok(read) => assert_eq!(canonical_json(&read), written),
            Err(fault) => assert!(
                has_number_key(&value),
                "an entry callgate wrote is refused: {fault:?}"
            ),
        }
    }
});
