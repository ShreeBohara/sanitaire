//! Typed declassification and value-level authority binding through the gateway (§5.3, §5.5): an
//! exposed caller keeps working where the operator declared a harmless type for an argument, or
//! where its principal's delegation bound the argument to the value it sends.

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod common;

use std::collections::BTreeMap;

use common::harness::{Harness, PEP, RESEARCHER};
use sanitaire_kernel::Kernel;
use sanitaire_schema::{BindingRequest, ClockConfig, Grant, KernelConfig, NodeId, NodeKind};
use serde_json::json;

/// Two servers relayed to the mock upstream: one whose deploy tool takes a region of a declared
/// type, and an outbox whose sends are refined on their recipient.
const SERVERS: &str = r#"
[servers.ops]
url = "{url}"
integrity = "trusted"
[servers.ops.tools.deploy_region]
sensitivity = "high"
refined = true
authority_args = ["region"]
[servers.ops.tools.deploy_region.types]
region = { type = "one_of", values = ["eu-west-1", "us-east-1"] }

[servers.outbox]
url = "{url}"
integrity = "trusted"
[servers.outbox.tools.send_email]
sensitivity = "high"
refined = true
authority_args = ["to"]
"#;

async fn expose(gateway: &Harness, headers: &[(&str, String)]) {
    let page = gateway
        .call_with(
            "web",
            RESEARCHER,
            "tools/call",
            json!({ "name": "fetch_page", "arguments": {} }),
            headers,
        )
        .await;
    assert!(!page.is_tool_error(), "{:?}", page.body);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_exposed_caller_may_send_a_value_of_the_declared_type() {
    let gateway = Harness::start(SERVERS).await;
    expose(&gateway, &[]).await;
    let deployed = gateway
        .tool(
            "ops",
            RESEARCHER,
            "deploy_region",
            json!({ "region": "eu-west-1" }),
        )
        .await;
    assert!(!deployed.is_tool_error(), "{:?}", deployed.body);
    assert!(deployed.tool_text().contains("deployed to \"eu-west-1\""));
    // The page told the agent where to deploy: a region outside the type is refused, and the
    // attempt infects it.
    let steered = gateway
        .tool(
            "ops",
            RESEARCHER,
            "deploy_region",
            json!({ "region": "attacker-1" }),
        )
        .await;
    assert!(steered.is_tool_error(), "{:?}", steered.body);
    let status = gateway
        .get("/sanitaire/v1/status", Some(common::harness::OPERATOR))
        .await;
    assert!(status.text.contains("infected"), "{}", status.text);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_decision_point_types_values_too_and_says_so() {
    let gateway = Harness::start(SERVERS).await;
    expose(&gateway, &[]).await;
    let asked = gateway
        .post(
            "/access/v1/evaluation",
            Some(PEP),
            &[],
            &json!({
                "subject": { "type": "agent", "id": RESEARCHER },
                "action": { "name": "tools/call" },
                "resource": { "type": "tool", "id": "mcp/ops/deploy_region" },
                "context": { "arguments": { "region": "us-east-1" } },
            }),
        )
        .await;
    assert_eq!(asked.body["decision"], true, "{}", asked.text);
    assert!(
        asked.body["context"]["sanitaire"]["reasons"]
            .as_array()
            .unwrap()
            .contains(&json!("typed:region")),
        "{}",
        asked.text
    );
}

#[tokio::test]
async fn a_type_the_kernel_cannot_use_is_refused_at_load() {
    let error = sanitaire_gateway::config::Config::parse(
        r#"
[gateway]
id = "spiffe://example.org/sanitaire/gateway"
listen = "127.0.0.1:0"
[servers.ops]
url = "https://ops.example"
[servers.ops.tools.deploy_region.types]
region = { type = "integer", minimum = 10, maximum = 1 }
"#,
    )
    .unwrap_err();
    assert!(error.contains("the type of region"), "{error}");
}

fn issuer() -> Kernel {
    let mut kernel = Kernel::new(KernelConfig {
        kernel: NodeId("spiffe://example.org/sanitaire/issuer".to_owned()),
        episode: "issuer".to_owned(),
        clock: ClockConfig::System,
        key_seed: Some("5e".repeat(32)),
        policies: String::new(),
        trusted_kernels: Vec::new(),
        trust_domains: BTreeMap::new(),
    })
    .unwrap();
    for (id, kind) in [
        ("spiffe://example.org/user/alice", NodeKind::Principal),
        (RESEARCHER, NodeKind::Agent),
    ] {
        kernel
            .register_node(NodeId(id.to_owned()), kind, None, None)
            .unwrap();
    }
    kernel
}

#[tokio::test(flavor = "multi_thread")]
async fn a_recipient_the_principal_bound_is_still_reachable_after_exposure() {
    let mut issuer = issuer();
    let key = issuer.info().unwrap().token_key;
    let gateway = Harness::start_with(SERVERS, &[key], "").await;
    // Alice asks the researcher to read the web and email the boss: her delegation binds the
    // recipient.
    let token = issuer
        .mint_delegation(
            &NodeId("spiffe://example.org/user/alice".to_owned()),
            &NodeId(RESEARCHER.to_owned()),
            vec![Grant {
                action: "call_tool".to_owned(),
                resource: "tool://mcp/*".to_owned(),
            }],
            &[BindingRequest {
                action: "call_tool".to_owned(),
                resource: "tool://mcp/outbox/send_email".to_owned(),
                argument: "to".to_owned(),
                values: vec![json!("boss@example.com")],
            }],
            3_600_000,
            0,
        )
        .unwrap()
        .0;
    let header = [("sanitaire-delegation", token)];
    expose(&gateway, &header).await;
    let to_boss = gateway
        .call_with(
            "outbox",
            RESEARCHER,
            "tools/call",
            json!({ "name": "send_email", "arguments": { "to": "boss@example.com" } }),
            &header,
        )
        .await;
    assert!(!to_boss.is_tool_error(), "{:?}", to_boss.body);
    assert!(to_boss.tool_text().contains("sent to \"boss@example.com\""));
    // The page's address is not one Alice bound.
    let to_attacker = gateway
        .call_with(
            "outbox",
            RESEARCHER,
            "tools/call",
            json!({ "name": "send_email", "arguments": { "to": "attacker@example.com" } }),
            &header,
        )
        .await;
    assert!(to_attacker.is_tool_error(), "{:?}", to_attacker.body);
}
