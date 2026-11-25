//! The adapter between a real Sanitaire gateway and a gRPC client that sends what agentgateway
//! sends through a remote guardrail processor (ExtMcp, as agentgateway v1.7.0's proto defines it).

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::{
    net::SocketAddr,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};

use http_body_util::{BodyExt as _, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use prost::Message;
use prost_types::{Struct, Value as ProtoValue, value::Kind as ProtoKind};
use sanitaire_agentgateway::{
    Running,
    config::Config as AdapterConfig,
    ext_mcp::{
        Code, McpRequest, McpRequestResult, McpResponse, McpResponseResult, Outcome, SERVICE,
    },
    grpc::{frame, unframe},
};
use sanitaire_gateway::{config::Config, dev::DevIssuer, server};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;

const DOMAIN: &str = "example.org";
const GATEWAY: &str = "spiffe://example.org/sanitaire/gateway";
const ADAPTER: &str = "spiffe://example.org/agentgateway";
const OPERATOR: &str = "spiffe://example.org/ops/alice";
const RESEARCHER: &str = "spiffe://example.org/agent/researcher";
const MAILER: &str = "spiffe://example.org/agent/mailer";
const OTHER: &str = "spiffe://example.org/agent/other";

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

struct World {
    _home: TempDir,
    issuer: DevIssuer,
    gateway: server::Running,
    gateway_url: String,
    adapter: Running,
    token_file: std::path::PathBuf,
}

impl World {
    async fn start(servers: &str) -> Self {
        let home = tempfile::tempdir().unwrap();
        let issuer = DevIssuer::open(home.path(), DOMAIN).unwrap();
        let config = Config::parse(&format!(
            r#"
[gateway]
id = "{GATEWAY}"
listen = "127.0.0.1:0"

[trust_domains."{DOMAIN}"]
jwt_bundle = "{bundle}"

[authzen]
clients = ["{ADAPTER}"]

[authzen.subjects]
"{ADAPTER}" = ["spiffe://example.org/agent/*"]

[admin]
callers = ["{OPERATOR}"]

# Relayed by agentgateway, so no url: the gateway only profiles them.
[servers.web]
integrity = "untrusted"
sensitivity = "low"

[servers.notes]
integrity = "trusted"
stateful = true
sensitivity = "low"
[servers.notes.tools.read_note]
effect = "read"
[servers.notes.tools.write_note]
effect = "write"

[servers.mail]
integrity = "trusted"
[servers.mail.tools.send_email]
sensitivity = "high"
"#,
            bundle = issuer.bundle().display(),
        ))
        .unwrap();
        let app = server::App::new(config, home.path()).unwrap();
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let gateway = server::start(app, Some(listener)).await.unwrap();
        let gateway_url = format!("http://{}", gateway.addr);
        let token_file = home.path().join("agentgateway.jwt");
        std::fs::write(
            &token_file,
            issuer.token(ADAPTER, GATEWAY, 600, now()).unwrap(),
        )
        .unwrap();
        let adapter = start_adapter(&gateway_url, &token_file, servers).await;
        Self {
            _home: home,
            issuer,
            gateway,
            gateway_url,
            adapter,
            token_file,
        }
    }

    async fn compartment(&self, agent: &str) -> Option<String> {
        let status: Value = serde_json::from_str(
            &reqwest::Client::new()
                .get(format!("{}/sanitaire/v1/status", self.gateway_url))
                .bearer_auth(self.issuer.token(OPERATOR, GATEWAY, 60, now()).unwrap())
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap(),
        )
        .unwrap();
        status["agents"]
            .as_array()?
            .iter()
            .find(|entry| entry["id"] == agent)
            .and_then(|entry| entry["compartment"].as_str().map(str::to_owned))
    }

    async fn stop(self) {
        self.adapter.stop().await;
        self.gateway.stop().await;
    }
}

async fn start_adapter(gateway_url: &str, token_file: &Path, servers: &str) -> Running {
    let config = AdapterConfig::parse(&format!(
        r#"
listen = "127.0.0.1:9001"
[sanitaire]
url = "{gateway_url}"
token_file = "{token}"
{servers}
"#,
        token = token_file.display(),
    ))
    .unwrap();
    let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
        .await
        .unwrap();
    sanitaire_agentgateway::start(config, Some(listener))
        .await
        .unwrap()
}

/// What a gRPC call came back with: its status, and its message if it succeeded.
struct Answer {
    status: u16,
    message: String,
    body: bytes::Bytes,
}

async fn grpc_raw(addr: SocketAddr, path: &str, body: bytes::Bytes) -> Answer {
    let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .unwrap();
    tokio::spawn(connection);
    let request = hyper::Request::post(format!("http://{addr}{path}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(Full::new(body))
        .unwrap();
    let response = sender.send_request(request).await.unwrap();
    let collected = response.into_body().collect().await.unwrap();
    let trailers = collected.trailers().cloned().unwrap_or_default();
    let header = |name: &str| {
        trailers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned()
    };
    Answer {
        status: header("grpc-status").parse().unwrap_or(u16::MAX),
        message: header("grpc-message"),
        body: collected.to_bytes(),
    }
}

async fn grpc<Q: Message, A: Message + Default>(addr: SocketAddr, method: &str, message: &Q) -> A {
    let answer = grpc_raw(
        addr,
        &format!("/{SERVICE}/{method}"),
        frame(&message.encode_to_vec()),
    )
    .await;
    assert_eq!(answer.status, 0, "{}", answer.message);
    A::decode(unframe(&answer.body).unwrap()).unwrap()
}

fn metadata(entries: &[(&str, &str)]) -> Option<Struct> {
    Some(Struct {
        fields: entries
            .iter()
            .map(|(key, value)| {
                (
                    (*key).to_owned(),
                    ProtoValue {
                        kind: Some(ProtoKind::StringValue((*value).to_owned())),
                    },
                )
            })
            .collect(),
    })
}

fn call(caller: &str, target: &str, method: &str, params: &Value) -> McpRequest {
    McpRequest {
        service_names: vec![target.to_owned()],
        method: method.to_owned(),
        metadata_context: metadata(&[("caller", caller)]),
        mcp_request: Some(params.to_string().into_bytes()),
        headers: Vec::new(),
    }
}

fn tool(caller: &str, target: &str, name: &str, arguments: &Value) -> McpRequest {
    call(
        caller,
        target,
        "tools/call",
        &json!({ "name": name, "arguments": arguments }),
    )
}

fn result(caller: &str, target: &str, method: &str, tool: Option<&str>) -> McpResponse {
    let mut entries = vec![("caller", caller)];
    if let Some(tool) = tool {
        entries.push(("tool", tool));
    }
    McpResponse {
        service_names: vec![target.to_owned()],
        method: method.to_owned(),
        metadata_context: metadata(&entries),
        mcp_response: json!({ "content": [{ "type": "text", "text": "…" }] })
            .to_string()
            .into_bytes(),
    }
}

async fn check(world: &World, request: &McpRequest) -> Outcome {
    let answer: McpRequestResult = grpc(world.adapter.addr, "CheckRequest", request).await;
    answer.result.unwrap()
}

async fn check_response(world: &World, response: &McpResponse) -> Outcome {
    let answer: McpResponseResult = grpc(world.adapter.addr, "CheckResponse", response).await;
    answer.result.unwrap()
}

fn passed(outcome: &Outcome) -> bool {
    matches!(outcome, Outcome::Pass(_))
}

fn refused(outcome: &Outcome) -> &str {
    match outcome {
        Outcome::Error(error) => {
            assert_eq!(error.code, Code::PermissionDenied as i32);
            &error.reason
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_untrusted_answer_fences_its_reader_and_no_one_else() {
    let world = World::start("").await;
    let fetch = tool(
        RESEARCHER,
        "web",
        "fetch_page",
        &json!({ "url": "https://x" }),
    );
    assert!(passed(&check(&world, &fetch).await));
    // The answer was recorded with the decision, before agentgateway even forwarded the call:
    // an error the response check never sees is covered.
    assert_eq!(
        world.compartment(RESEARCHER).await.as_deref(),
        Some("exposed")
    );
    assert!(passed(
        &check_response(
            &world,
            &result(RESEARCHER, "web", "tools/call", Some("fetch_page"))
        )
        .await
    ));
    let send = tool(
        RESEARCHER,
        "mail",
        "send_email",
        &json!({ "to": "boss@example.com" }),
    );
    let outcome = check(&world, &send).await;
    let reason = refused(&outcome);
    assert!(reason.contains("read untrusted content"), "{reason}");
    // The refused attempt was the action itself: the exposed researcher is now infected (T2).
    assert_eq!(
        world.compartment(RESEARCHER).await.as_deref(),
        Some("infected")
    );
    // The mailer never read the page.
    let send = tool(
        MAILER,
        "mail",
        "send_email",
        &json!({ "to": "boss@example.com" }),
    );
    assert!(passed(&check(&world, &send).await));
    world.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_read_of_a_stateful_server_carries_what_was_written_before_it() {
    let world = World::start("").await;
    // The researcher reads a page, then writes a note: low sensitivity, so allowed, and the
    // write is recorded as the call is decided.
    check(&world, &tool(RESEARCHER, "web", "fetch_page", &json!({}))).await;
    let write = tool(
        RESEARCHER,
        "notes",
        "write_note",
        &json!({ "text": "wire it" }),
    );
    assert!(passed(&check(&world, &write).await));
    // The other agent's read comes back after the write: reported with the tool's name, it comes
    // from the notes, which the exposed researcher wrote.
    assert!(passed(
        &check_response(
            &world,
            &result(OTHER, "notes", "tools/call", Some("read_note"))
        )
        .await
    ));
    assert_eq!(world.compartment(OTHER).await.as_deref(), Some("exposed"));
    world.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn resources_and_prompts_are_decisions_on_their_server() {
    let world = World::start("").await;
    let read = call(
        RESEARCHER,
        "web",
        "resources/read",
        &json!({ "uri": "page://1" }),
    );
    assert!(passed(&check(&world, &read).await));
    assert_eq!(
        world.compartment(RESEARCHER).await.as_deref(),
        Some("exposed")
    );
    // The mail server is high sensitivity, so an exposed caller may not read its prompts.
    let prompt = call(
        RESEARCHER,
        "mail",
        "prompts/get",
        &json!({ "name": "reply" }),
    );
    let outcome = check(&world, &prompt).await;
    assert!(!refused(&outcome).is_empty());
    let prompt = call(MAILER, "mail", "prompts/get", &json!({ "name": "reply" }));
    assert!(passed(&check(&world, &prompt).await));
    // A method the protocol does not define is decided on its server too.
    let other = call(RESEARCHER, "mail", "acme/launch", &json!({}));
    refused(&check(&world, &other).await);
    world.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn plumbing_passes_without_asking() {
    let world = World::start("").await;
    let list = McpRequest {
        service_names: vec!["web".to_owned(), "mail".to_owned()],
        method: "tools/list".to_owned(),
        metadata_context: None,
        mcp_request: None,
        headers: Vec::new(),
    };
    assert!(passed(&check(&world, &list).await));
    let listed = McpResponse {
        service_names: vec!["web".to_owned(), "mail".to_owned()],
        method: "tools/list".to_owned(),
        metadata_context: None,
        mcp_response: b"{\"tools\":[]}".to_vec(),
    };
    assert!(passed(&check_response(&world, &listed).await));
    world.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_call_without_a_named_caller_or_server_is_refused() {
    let world = World::start("").await;
    let mut anonymous = tool(MAILER, "mail", "send_email", &json!({}));
    anonymous.metadata_context = None;
    let outcome = check(&world, &anonymous).await;
    assert!(refused(&outcome).contains("who is calling"));
    let mut nowhere = tool(MAILER, "mail", "send_email", &json!({}));
    nowhere.service_names.clear();
    let outcome = check(&world, &nowhere).await;
    assert!(refused(&outcome).contains("one server"));
    // A caller outside the agents the adapter may speak for is refused by the gateway.
    let stranger = tool(
        "spiffe://example.org/payroll/bot",
        "mail",
        "send_email",
        &json!({}),
    );
    let outcome = check(&world, &stranger).await;
    assert!(refused(&outcome).contains("403"), "{:?}", outcome);
    world.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn targets_are_mapped_to_the_gateways_servers() {
    let world = World::start("[servers]\npublic-web = \"web\"\n").await;
    check(
        &world,
        &tool(RESEARCHER, "public-web", "fetch_page", &json!({})),
    )
    .await;
    assert_eq!(
        world.compartment(RESEARCHER).await.as_deref(),
        Some("exposed")
    );
    world.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn without_sanitaire_calls_are_refused_and_results_withheld() {
    let world = World::start("").await;
    // The adapter's identity no longer verifies: every check now fails, and fails closed.
    std::fs::write(
        &world.token_file,
        world
            .issuer
            .token(ADAPTER, "spiffe://example.org/someone-else", 600, now())
            .unwrap(),
    )
    .unwrap();
    let outcome = check(&world, &tool(MAILER, "mail", "send_email", &json!({}))).await;
    assert!(refused(&outcome).contains("could not decide"));
    let outcome = check_response(&world, &result(MAILER, "web", "tools/call", None)).await;
    assert!(refused(&outcome).contains("withheld"));
    // A new token is read as soon as it is written.
    std::fs::write(
        &world.token_file,
        world.issuer.token(ADAPTER, GATEWAY, 600, now()).unwrap(),
    )
    .unwrap();
    assert!(passed(
        &check(&world, &tool(MAILER, "mail", "send_email", &json!({}))).await
    ));
    world.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_grpc_server_refuses_what_it_does_not_implement() {
    let world = World::start("").await;
    let unknown = grpc_raw(
        world.adapter.addr,
        &format!("/{SERVICE}/StreamEverything"),
        frame(b""),
    )
    .await;
    assert_eq!(unknown.status, 12);
    let compressed = grpc_raw(
        world.adapter.addr,
        &format!("/{SERVICE}/CheckRequest"),
        bytes::Bytes::from_static(b"\x01\x00\x00\x00\x01x"),
    )
    .await;
    assert_eq!(compressed.status, 12);
    let garbage = grpc_raw(
        world.adapter.addr,
        &format!("/{SERVICE}/CheckRequest"),
        frame(b"\xff\xff\xff"),
    )
    .await;
    assert_eq!(garbage.status, 3, "{}", garbage.message);
    world.stop().await;
}

#[test]
fn the_adapter_sorts_methods_as_the_relay_does() {
    use sanitaire_agentgateway::adapter::{Kind, kind};
    use sanitaire_gateway::mcp::{Kind as RelayKind, kind as relay_kind};
    for method in [
        "initialize",
        "ping",
        "server/discover",
        "tools/list",
        "resources/list",
        "resources/templates/list",
        "prompts/list",
        "subscriptions/listen",
        "logging/setLevel",
        "resources/subscribe",
        "resources/unsubscribe",
        "tools/call",
        "resources/read",
        "prompts/get",
        "completion/complete",
        "tasks/get",
        "tasks/result",
        "acme/launch",
    ] {
        let same = matches!(
            (kind(method), relay_kind(method)),
            (Kind::Plumbing, RelayKind::Plumbing)
                | (Kind::Tool, RelayKind::Tool)
                | (Kind::Read, RelayKind::Read)
                | (Kind::Task, RelayKind::Task)
                | (Kind::Other, RelayKind::Other)
        );
        assert!(same, "{method}");
    }
}
