//! The gateway's untrusted inputs: JSON-RPC messages, routing headers and token exchange forms
//! from clients, event streams from servers, and the request states clients hand back. Nothing may
//! panic, and a request state the gateway wrapped may only come back with exactly the state it
//! wrapped.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ring::hmac;
use sanitaire_gateway::{mcp, sse};

fuzz_target!(|data: &[u8]| {
    // The token exchange's form, which the gateway parses at /oauth2/token.
    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(request) = sanitaire_broker::exchange::ExchangeRequest::from_form(text)
    {
        let _ = request.target();
    }
    if let Ok((message, value)) = mcp::Message::parse(data) {
        let issued = mcp::Issued {
            progress_token: value["params"].get("progressToken").cloned(),
            subscription: value.get("id").cloned(),
        };
        let _ = mcp::server_notification(&value, &issued);
        if let Ok(text) = std::str::from_utf8(data) {
            let _ = mcp::relayed_header("traceparent", text, mcp::Relay::Plain);
            let _ = mcp::relayed_header("mcp-protocol-version", text, mcp::Relay::Plain);
        }
        let _ = mcp::client_notification(&value);
        if let Some(number) = value.get("n").and_then(serde_json::Value::as_number) {
            let _ = mcp::numbers_match(&String::from_utf8_lossy(data), number);
        }
        let _ = mcp::definition_digest(&value);
        let _ = mcp::param_headers(&value);
        if let mcp::Message::Request { method, params, .. } = message {
            let _ = mcp::kind(&method);
            let era = mcp::era(&params);
            let _ = mcp::declares_tasks(&params);
            let name = mcp::name_of(&method, &params);
            let routing = mcp::Routing {
                version: Some(mcp::MODERN_VERSION.to_owned()),
                method: Some(method.clone()),
                name: name.clone(),
            };
            let _ = mcp::check_routing(era, &method, &params, &routing);
            // The request checked against headers that claim what its own tool declares.
            let declared = mcp::param_headers(&value["params"]["tool"]);
            let headers: Vec<(String, Vec<String>)> = declared
                .keys()
                .map(|header| (header.clone(), vec![name.clone().unwrap_or_default()]))
                .collect();
            let _ = mcp::check_param_headers(&method, &params, Some(&declared), &headers);
            let _ = mcp::StateBinding::of("spiffe://example.org/agent/a", "s", &method, &params);
        }
    }

    // An event stream, cut at an arbitrary point.
    let cut = data.first().map_or(0, |byte| usize::from(*byte) % (data.len() + 1));
    let mut parser = sse::Parser::default();
    if let Ok(events) = parser.push(&data[..cut]) {
        for event in events {
            let _ = event.to_wire();
        }
    }
    let _ = parser.push(&data[cut..]);

    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let _ = mcp::decode_header(text);
    let key = hmac::Key::new(hmac::HMAC_SHA256, b"fuzzing key");
    let binding = mcp::StateBinding {
        caller: "spiffe://example.org/agent/a".to_owned(),
        server: "notes".to_owned(),
        method: "tools/call".to_owned(),
        digest: "0".repeat(64),
    };
    // Arbitrary text unwraps only if it is an envelope this key made, which a fuzzer cannot forge.
    assert!(mcp::unwrap_state(&key, &binding, text, 0).is_err());
    // A real envelope unwraps to its state, and any change to it either fails or still yields
    // exactly that state (a Base64 character's unused low bits do not change what it decodes to).
    let wrapped = mcp::wrap_state(&key, &binding, text, 0).expect("wrapping never fails");
    assert_eq!(mcp::unwrap_state(&key, &binding, &wrapped, 1).as_deref(), Ok(text));
    let mut bytes = wrapped.into_bytes();
    let at = data.len().wrapping_mul(31) % bytes.len();
    bytes[at] ^= 1 << (data.len() % 7);
    if let Ok(changed) = String::from_utf8(bytes)
        && let Ok(state) = mcp::unwrap_state(&key, &binding, &changed, 1)
    {
        assert_eq!(state, text);
    }
});
