//! The AuthZEN decision API and the operator routes over the same kernel as the relay, and
//! delegation tokens presented to the gateway.

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod common;

use std::collections::BTreeMap;

use common::harness::{GATEWAY, Harness, MAILER, OPERATOR, OTHER, PEP, RESEARCHER};
use sanitaire_kernel::Kernel;
use sanitaire_schema::{ClockConfig, Grant, KernelConfig, NodeId, NodeKind};
use serde_json::{Value, json};

fn evaluation(subject: &str, tool: &str) -> Value {
    json!({
        "subject": { "type": "agent", "id": subject },
        "action": { "name": "call_tool" },
        "resource": { "type": "tool", "id": tool },
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn the_metadata_names_the_endpoints() {
    let gateway = Harness::start("").await;
    let metadata = gateway
        .get("/.well-known/authzen-configuration", None)
        .await;
    assert_eq!(metadata.body["policy_decision_point"], gateway.url);
    assert_eq!(
        metadata.body["access_evaluation_endpoint"],
        format!("{}/access/v1/evaluation", gateway.url)
    );
    assert_eq!(
        metadata.body["access_evaluations_endpoint"],
        format!("{}/access/v1/evaluations", gateway.url)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn only_configured_enforcement_points_may_ask() {
    let gateway = Harness::start("").await;
    let body = evaluation(RESEARCHER, "mcp/mail/send_email");
    let anonymous = gateway
        .post("/access/v1/evaluation", None, &[], &body)
        .await;
    assert_eq!(anonymous.status, 401);
    // An agent may not ask about itself or anyone else.
    let agent = gateway
        .post("/access/v1/evaluation", Some(RESEARCHER), &[], &body)
        .await;
    assert_eq!(agent.status, 403);
    let pep = gateway
        .post(
            "/access/v1/evaluation",
            Some(PEP),
            &[("x-request-id", "req-42".to_owned())],
            &body,
        )
        .await;
    assert_eq!(pep.status, 200);
    assert_eq!(pep.body["decision"], true);
    assert_eq!(pep.headers["x-request-id"], "req-42");
    let missing = gateway
        .post(
            "/access/v1/evaluation",
            Some(PEP),
            &[],
            &json!({ "action": { "name": "call_tool" } }),
        )
        .await;
    assert_eq!(missing.status, 400);
    assert!(missing.text.contains("subject"), "{}", missing.text);
}

#[tokio::test(flavor = "multi_thread")]
async fn decisions_follow_the_flows_an_enforcement_point_reports() {
    let gateway = Harness::start("").await;
    let send = evaluation(RESEARCHER, "mcp/mail/send_email");
    let allowed = gateway
        .post("/access/v1/evaluation", Some(PEP), &[], &send)
        .await;
    assert_eq!(allowed.body["decision"], true);
    assert_eq!(allowed.body["context"]["sanitaire"]["verdict"], "allow");

    // The enforcement point reports that a fetched page reached the researcher.
    let flow = gateway
        .post(
            "/sanitaire/v1/flows",
            Some(PEP),
            &[],
            &json!({
                "subject": { "type": "agent", "id": RESEARCHER },
                "resource": { "type": "tool", "id": "mcp/web/fetch_page" },
                "direction": "result",
            }),
        )
        .await;
    assert_eq!(flow.status, 200, "{}", flow.text);
    assert_eq!(
        flow.body,
        json!({ "recorded": true, "compartment": "exposed" })
    );

    let denied = gateway
        .post("/access/v1/evaluation", Some(PEP), &[], &send)
        .await;
    assert_eq!(denied.body["decision"], false);
    let context = &denied.body["context"];
    assert!(
        context["reason_admin"]["403"]
            .as_str()
            .unwrap()
            .contains("read untrusted content")
    );
    assert_eq!(context["sanitaire"]["compartment"], "exposed");
    // MCP's own method name works as the action, as COAZ-MCP's mapping uses it.
    let coaz = json!({
        "subject": { "type": "agent", "id": RESEARCHER },
        "action": { "name": "tools/call" },
        "resource": { "type": "tool", "id": "mcp/mail/send_email" },
    });
    assert_eq!(
        gateway
            .post("/access/v1/evaluation", Some(PEP), &[], &coaz)
            .await
            .body["decision"],
        false
    );
    let unknown = json!({
        "subject": { "type": "agent", "id": RESEARCHER },
        "action": { "name": "delete_everything" },
        "resource": { "type": "tool", "id": "mcp/mail/send_email" },
    });
    let refused = gateway
        .post("/access/v1/evaluation", Some(PEP), &[], &unknown)
        .await;
    assert_eq!(refused.body["decision"], false);
    assert_eq!(
        refused.body["context"]["sanitaire"]["reasons"],
        json!(["unknown-action"])
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_relay_and_the_decision_point_share_one_contact_graph() {
    let gateway = Harness::start("").await;
    // A stateful server: the researcher writes after reading the web, through the relay...
    gateway
        .tool("web", RESEARCHER, "fetch_page", json!({}))
        .await;
    gateway
        .tool("notes", RESEARCHER, "write_note", json!({ "text": "x" }))
        .await;
    // ...and another gateway reports that the mailer read the notes.
    gateway
        .post(
            "/sanitaire/v1/flows",
            Some(PEP),
            &[],
            &json!({
                "subject": { "type": "agent", "id": MAILER },
                "resource": { "type": "tool", "id": "mcp/notes/read_note" },
                "direction": "result",
            }),
        )
        .await;
    let decision = gateway
        .post(
            "/access/v1/evaluation",
            Some(PEP),
            &[],
            &evaluation(MAILER, "mcp/mail/send_email"),
        )
        .await;
    assert_eq!(decision.body["decision"], false);
    let relayed = gateway
        .tool(
            "mail",
            MAILER,
            "send_email",
            json!({ "to": "x@example.com" }),
        )
        .await;
    assert!(relayed.is_tool_error());
}

#[tokio::test(flavor = "multi_thread")]
async fn batches_take_defaults_and_short_circuit_as_asked() {
    let gateway = Harness::start("").await;
    gateway
        .tool("web", RESEARCHER, "fetch_page", json!({}))
        .await;
    let batch = |semantic: Option<&str>| {
        let mut body = json!({
            "subject": { "type": "agent", "id": RESEARCHER },
            "action": { "name": "call_tool" },
            "evaluations": [
                { "resource": { "type": "tool", "id": "mcp/notes/read_note" } },
                { "resource": { "type": "tool", "id": "mcp/mail/send_email" } },
                { "resource": { "type": "tool", "id": "mcp/notes/write_note" } },
                { "subject": { "type": "agent", "id": OTHER }, "resource": { "type": "tool", "id": "mcp/mail/send_email" } },
            ],
        });
        if let Some(semantic) = semantic {
            body["options"] = json!({ "evaluations_semantic": semantic });
        }
        body
    };
    let decisions = |reply: &common::harness::Reply| -> Vec<bool> {
        reply.body["evaluations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|decision| decision["decision"].as_bool().unwrap())
            .collect()
    };
    let all = gateway
        .post("/access/v1/evaluations", Some(PEP), &[], &batch(None))
        .await;
    assert_eq!(decisions(&all), vec![true, false, true, true]);
    let first_deny = gateway
        .post(
            "/access/v1/evaluations",
            Some(PEP),
            &[],
            &batch(Some("deny_on_first_deny")),
        )
        .await;
    assert_eq!(decisions(&first_deny), vec![true, false]);
    let first_permit = gateway
        .post(
            "/access/v1/evaluations",
            Some(PEP),
            &[],
            &batch(Some("permit_on_first_permit")),
        )
        .await;
    assert_eq!(decisions(&first_permit), vec![true]);
    let unknown = gateway
        .post(
            "/access/v1/evaluations",
            Some(PEP),
            &[],
            &batch(Some("majority")),
        )
        .await;
    assert_eq!(unknown.status, 400);
    // Without evaluations, it is a single evaluation.
    let single = gateway
        .post(
            "/access/v1/evaluations",
            Some(PEP),
            &[],
            &evaluation(OTHER, "mcp/notes/read_note"),
        )
        .await;
    assert_eq!(single.body["decision"], true);
    let incomplete = gateway
        .post(
            "/access/v1/evaluations",
            Some(PEP),
            &[],
            &json!({ "evaluations": [{ "resource": { "type": "tool", "id": "mcp/notes/read_note" } }] }),
        )
        .await;
    assert_eq!(incomplete.status, 400);
}

#[tokio::test(flavor = "multi_thread")]
async fn only_an_enforced_evaluation_changes_anything() {
    let gateway = Harness::start("").await;
    gateway
        .tool("web", RESEARCHER, "fetch_page", json!({}))
        .await;
    let mut send = evaluation(RESEARCHER, "mcp/mail/send_email");
    // Asking is harmless...
    for _ in 0..3 {
        gateway
            .post("/access/v1/evaluation", Some(PEP), &[], &send)
            .await;
    }
    let status = gateway.get("/sanitaire/v1/status", Some(OPERATOR)).await;
    let compartment = |status: &Value, id: &str| {
        status["agents"]
            .as_array()
            .unwrap()
            .iter()
            .find(|agent| agent["id"] == id)
            .map(|agent| agent["compartment"].clone())
            .unwrap()
    };
    assert_eq!(compartment(&status.body, RESEARCHER), "exposed");
    // ...but an enforced one is the attempt itself: an exposed agent that tries a
    // high-sensitivity action becomes infected (T2).
    send["context"] = json!({ "sanitaire": { "enforce": true } });
    let denied = gateway
        .post("/access/v1/evaluation", Some(PEP), &[], &send)
        .await;
    assert_eq!(denied.body["decision"], false);
    let status = gateway.get("/sanitaire/v1/status", Some(OPERATOR)).await;
    assert_eq!(compartment(&status.body, RESEARCHER), "infected");
}

#[tokio::test(flavor = "multi_thread")]
async fn operators_read_the_state_and_release_agents() {
    let gateway = Harness::start("").await;
    gateway
        .tool("web", RESEARCHER, "fetch_page", json!({}))
        .await;
    assert_eq!(
        gateway
            .get("/sanitaire/v1/status", Some(RESEARCHER))
            .await
            .status,
        403
    );
    assert_eq!(gateway.get("/sanitaire/v1/status", None).await.status, 401);
    let release = json!({ "node": RESEARCHER });
    assert_eq!(
        gateway
            .post("/sanitaire/v1/release", Some(RESEARCHER), &[], &release)
            .await
            .status,
        403
    );
    let released = gateway
        .post("/sanitaire/v1/release", Some(OPERATOR), &[], &release)
        .await;
    assert_eq!(released.body["released"], true, "{}", released.text);
    let sent = gateway
        .tool(
            "mail",
            RESEARCHER,
            "send_email",
            json!({ "to": "x@example.com" }),
        )
        .await;
    assert!(!sent.is_tool_error(), "{:?}", sent.body);
    let status = gateway.get("/sanitaire/v1/status", Some(OPERATOR)).await;
    assert!(status.body["log"]["entries"].as_u64().unwrap() > 5);
}

/// A kernel elsewhere in example.org that delegates a principal's authority.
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
        (MAILER, NodeKind::Agent),
    ] {
        kernel
            .register_node(NodeId(id.to_owned()), kind, None, None)
            .unwrap();
    }
    kernel
}

fn mint(kernel: &mut Kernel, actor: &str, grants: Vec<Grant>) -> String {
    kernel
        .mint_delegation(
            &NodeId("spiffe://example.org/user/alice".to_owned()),
            &NodeId(actor.to_owned()),
            grants,
            3_600_000,
            1,
        )
        .unwrap()
        .0
}

#[tokio::test(flavor = "multi_thread")]
async fn a_delegation_token_bounds_what_its_actor_may_do() {
    let mut issuer = issuer();
    let key = issuer.info().unwrap().token_key;
    let gateway = Harness::start_with("", &[key], "").await;
    let notes_only = mint(
        &mut issuer,
        RESEARCHER,
        vec![Grant {
            action: "call_tool".to_owned(),
            resource: "tool://mcp/notes/*".to_owned(),
        }],
    );
    let header = [("sanitaire-delegation", notes_only.clone())];
    let notes = gateway
        .call_with(
            "notes",
            RESEARCHER,
            "tools/call",
            json!({ "name": "read_note", "arguments": {} }),
            &header,
        )
        .await;
    assert!(!notes.is_tool_error(), "{:?}", notes.body);
    let mail = gateway
        .call_with(
            "mail",
            RESEARCHER,
            "tools/call",
            json!({ "name": "send_email", "arguments": { "to": "x@example.com" } }),
            &header,
        )
        .await;
    assert!(mail.is_tool_error(), "{:?}", mail.body);
    assert!(
        mail.tool_text().contains("outside the authority delegated"),
        "{}",
        mail.tool_text()
    );
    // Leaving the token off does not lift the bound.
    let again = gateway
        .tool(
            "mail",
            RESEARCHER,
            "send_email",
            json!({ "to": "x@example.com" }),
        )
        .await;
    assert!(again.is_tool_error(), "{:?}", again.body);
    // A token whose actor is someone else is refused outright.
    let mailers = mint(
        &mut issuer,
        MAILER,
        vec![Grant {
            action: "*".to_owned(),
            resource: "*".to_owned(),
        }],
    );
    let stolen = gateway
        .call_with(
            "mail",
            RESEARCHER,
            "tools/list",
            json!({}),
            &[("sanitaire-delegation", mailers)],
        )
        .await;
    assert_eq!(stolen.status, 403);
    assert!(
        stolen.body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("current actor"),
        "{:?}",
        stolen.body
    );
    // So is a token from a kernel the trust domain does not name.
    let mut stranger = Kernel::new(KernelConfig {
        key_seed: Some("77".repeat(32)),
        ..issuer_config()
    })
    .unwrap();
    for (id, kind) in [
        ("spiffe://example.org/user/alice", NodeKind::Principal),
        (OTHER, NodeKind::Agent),
    ] {
        stranger
            .register_node(NodeId(id.to_owned()), kind, None, None)
            .unwrap();
    }
    let forged = mint(
        &mut stranger,
        OTHER,
        vec![Grant {
            action: "*".to_owned(),
            resource: "*".to_owned(),
        }],
    );
    let refused = gateway
        .call_with(
            "mail",
            OTHER,
            "tools/list",
            json!({}),
            &[("sanitaire-delegation", forged)],
        )
        .await;
    assert_eq!(refused.status, 403);
}

fn issuer_config() -> KernelConfig {
    KernelConfig {
        kernel: NodeId("spiffe://example.org/sanitaire/stranger".to_owned()),
        episode: "stranger".to_owned(),
        clock: ClockConfig::System,
        key_seed: None,
        policies: String::new(),
        trusted_kernels: Vec::new(),
        trust_domains: BTreeMap::new(),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_gateway_can_require_a_delegation() {
    let mut issuer = issuer();
    let key = issuer.info().unwrap().token_key;
    let gateway = Harness::start_with("", &[key], "require_delegation = true").await;
    let refused = gateway
        .tool("notes", RESEARCHER, "read_note", json!({}))
        .await;
    assert!(refused.is_tool_error(), "{:?}", refused.body);
    assert!(
        refused.tool_text().contains("no-delegation"),
        "{}",
        refused.tool_text()
    );
    let listed = gateway
        .call("notes", RESEARCHER, "tools/list", json!({}))
        .await;
    assert_eq!(listed.body["result"]["tools"], json!([]));
    let token = mint(
        &mut issuer,
        RESEARCHER,
        vec![Grant {
            action: "*".to_owned(),
            resource: "*".to_owned(),
        }],
    );
    let allowed = gateway
        .call_with(
            "notes",
            RESEARCHER,
            "tools/call",
            json!({ "name": "read_note", "arguments": {} }),
            &[("sanitaire-delegation", token)],
        )
        .await;
    assert!(!allowed.is_tool_error(), "{:?}", allowed.body);
    let _ = GATEWAY;
}
