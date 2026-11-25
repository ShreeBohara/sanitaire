//! ExtMcp checks as agentgateway sends them to `sanitaire agentgateway`: arbitrary bytes through
//! the gRPC framing, decoded as request and response checks, and the adapter's plan for each.
//! Nothing may panic, and a decoded message must encode to bytes that decode to the same bytes.

#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use prost::Message as _;
use sanitaire_agentgateway::{
    adapter,
    config::Config,
    ext_mcp::{McpRequest, McpResponse},
    grpc,
};

fn config() -> &'static Config {
    static CONFIG: OnceLock<Config> = OnceLock::new();
    CONFIG.get_or_init(|| {
        Config::parse(
            r#"
listen = "127.0.0.1:9001"
[sanitaire]
url = "https://sanitaire.example.org"
token_file = "/run/spire/agentgateway.jwt"
[callers]
subject = "agent://agentgateway/{id}"
[servers]
public-web = "web"
"#,
        )
        .expect("the fuzz configuration parses")
    })
}

fuzz_target!(|data: &[u8]| {
    let message = grpc::unframe(data).map(|message| message.to_vec());
    let body = message.as_deref().unwrap_or(data);
    if let Ok(request) = McpRequest::decode(body) {
        let _ = adapter::plan(config(), &request);
        let bytes = request.encode_to_vec();
        let again = McpRequest::decode(bytes.as_slice()).expect("a message it encoded decodes");
        assert_eq!(again.encode_to_vec(), bytes);
    }
    if let Ok(response) = McpResponse::decode(body) {
        let _ = adapter::report_target(config(), &response);
        let bytes = response.encode_to_vec();
        let again = McpResponse::decode(bytes.as_slice()).expect("a message it encoded decodes");
        assert_eq!(again.encode_to_vec(), bytes);
    }
    let framed = grpc::frame(body);
    assert_eq!(grpc::unframe(&framed).expect("a frame it made unframes").as_ref(), body);
});
