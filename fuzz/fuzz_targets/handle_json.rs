//! Arbitrary bytes as API requests to a kernel that already holds some state. The kernel must
//! never panic, and every response must be valid JSON. The kernel is rebuilt every few thousand
//! inputs so its evidence log does not grow without bound during long campaigns.
#![no_main]

use std::sync::{LazyLock, Mutex};

use libfuzzer_sys::fuzz_target;
use sanitaire_kernel::Kernel;

fn fresh() -> Kernel {
    let mut kernel = Kernel::from_json(
        r#"{"kernel":"kernel://fuzz","episode":"fuzz","clock":{"type":"manual","start_ms":1,"step_ms":1},"key_seed":"0909090909090909090909090909090909090909090909090909090909090909"}"#,
    )
    .unwrap();
    for request in [
        r#"{"op":"register_node","node":"feed://f","kind":"feed"}"#,
        r#"{"op":"register_node","node":"agent://a","kind":"agent"}"#,
        r#"{"op":"register_node","node":"agent://b","kind":"agent"}"#,
        r#"{"op":"register_node","node":"tool://t","kind":"tool"}"#,
        r#"{"op":"register_node","node":"credential://c","kind":"credential","sensitivity":"high"}"#,
        r#"{"op":"record_edge","from":"feed://f","to":"agent://a","kind":"reads","label":{"integrity":"untrusted","confidentiality":"public","origins":["feed://f"],"endorsements":[]}}"#,
    ] {
        kernel.handle_json(request);
    }
    kernel
}

static KERNEL: LazyLock<Mutex<(Kernel, u32)>> = LazyLock::new(|| Mutex::new((fresh(), 0)));

fuzz_target!(|data: &[u8]| {
    if let Ok(request) = std::str::from_utf8(data) {
        let mut state = KERNEL.lock().unwrap();
        state.1 += 1;
        if state.1 % 5_000 == 0 {
            state.0 = fresh();
        }
        let response = state.0.handle_json(request);
        serde_json::from_str::<serde_json::Value>(&response).unwrap();
    }
});
