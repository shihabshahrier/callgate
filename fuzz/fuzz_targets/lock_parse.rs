//! fuzzes: callgate_catalog::Lock
//!
//! CON-004 criterion 10 (#224): `callgate.lock` is read strictly before
//! `serve` offers any tool, and the file can be edited by hand or by a merge.
//! Any text must either parse or be refused with a message, never panic or
//! exhaust the stack; and a lock that parses must write back to text that
//! parses to the same lock, so `callgate tools accept` never writes a lock
//! the reader refuses.
#![no_main]

use callgate_catalog::lock::Lock;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    match Lock::parse(text) {
        Ok(lock) => {
            let written = lock.text();
            let again = Lock::parse(&written).expect("a lock's own text parses");
            assert_eq!(again, lock, "a lock does not read back as written");
        }
        Err(error) => assert!(!error.to_string().is_empty()),
    }
});
