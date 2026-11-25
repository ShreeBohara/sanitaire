//! Typed declassification's inputs (§5.3): an operator's type and an attacker's value, both
//! arbitrary JSON. Nothing may panic; a type that does not check accepts nothing; and a value a
//! type accepts always has an exact reference, so what the kernel checked is what a sink receives.

#![no_main]

use libfuzzer_sys::fuzz_target;
use sanitaire_kernel::value;
use sanitaire_schema::ValueType;
use serde_json::Value;

fuzz_target!(|data: &[u8]| {
    let Ok(Value::Array(pair)) = serde_json::from_slice::<Value>(data) else {
        return;
    };
    let [declared, candidate] = pair.as_slice() else {
        return;
    };
    let reference = value::reference(candidate);
    if let Some(reference) = &reference {
        assert!(value::is_reference(reference));
    }
    let Ok(value_type) = serde_json::from_value::<ValueType>(declared.clone()) else {
        return;
    };
    let checks = value::check(&value_type).is_ok();
    let accepted = value::conforms(&value_type, candidate);
    if accepted {
        assert!(checks, "a type that does not check accepted {candidate}");
        assert!(reference.is_some(), "an accepted value has no exact reference: {candidate}");
    }
    let _ = value::validator(&value_type);
});
