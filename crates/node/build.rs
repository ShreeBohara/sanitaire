//! Emits the per-platform link arguments a Node-API addon needs (and the WASI link setup).

fn main() {
    napi_build::setup();
}
