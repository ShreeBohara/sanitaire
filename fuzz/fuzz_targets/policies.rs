//! Arbitrary text as extra Cedar policies. Parsing and validation must fail cleanly; a policy set
//! that loads must evaluate every fact combination without panicking.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sanitaire_kernel::gate::{Facts, PolicyEngine};
use sanitaire_schema::{GateAction, NodeId};

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(engine) = PolicyEngine::new(text) {
            let (subject, tool) = (NodeId("agent://a".into()), NodeId("tool://t".into()));
            for facts in Facts::all() {
                let _ = engine.evaluate(&subject, GateAction::CallTool, &tool, &facts);
            }
        }
    }
});
