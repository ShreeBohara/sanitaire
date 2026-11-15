//! Arbitrary JSON as log entries. Canonicalization, hashing and chain verification must never
//! panic, and verification must be deterministic.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sanitaire_kernel::evidence;
use sanitaire_schema::LogEntry;

fuzz_target!(|data: &[u8]| {
    if let Ok(entries) = serde_json::from_slice::<Vec<LogEntry>>(data) {
        let first = evidence::verify_chain(&entries);
        assert_eq!(first, evidence::verify_chain(&entries));
        for entry in &entries {
            let _ = evidence::entry_hash(&entry.prev_hash, &entry.event);
        }
    }
});
