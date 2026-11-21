//! What reaches a server besides a call's arguments is gated too, every routing header must match
//! the body, servers' notifications and definitions are labelled or pinned, and clients may send
//! only the protocol's own notifications (fixes from automated security review).

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod common;

use common::harness::{Harness, MAILER, OPERATOR, OTHER, RESEARCHER};
use serde_json::{Value, json};

/// A credential-shaped secret, built at run time so the source holds none.
fn secret() -> String {
    format!("ghp_{}", "a".repeat(36))
}

const PUBLIC_SINK: &str = r#"
[servers.forum]
url = "{url}"
integrity = "trusted"
sensitivity = "low"
accepts = "public"
"#;

#[tokio::test(flavor = "multi_thread")]
async fn data_outside_the_arguments_is_labelled_like_the_arguments() {
    let gateway = Harness::start(PUBLIC_SINK).await;
    let post = |extra: Value| {
        let mut params =
            json!({ "name": "send_email", "arguments": { "to": "all@forum.example" } });
        for (key, value) in extra.as_object().unwrap() {
            params[key] = value.clone();
        }
        params
    };
    let ok = gateway
        .call("forum", OTHER, "tools/call", post(json!({})))
        .await;
    assert!(!ok.is_tool_error(), "{:?}", ok.body);
    // A credential sent to a public sink is refused wherever it travels in the request.
    for smuggled in [
        json!({ "arguments": { "to": "all@forum.example", "body": secret() } }),
        json!({ "inputResponses": { "k": { "action": "accept", "content": { "note": secret() } } } }),
        json!({ "_meta": { "x-note": secret() } }),
        json!({ "smuggled": secret() }),
    ] {
        let refused = gateway
            .call("forum", OTHER, "tools/call", post(smuggled.clone()))
            .await;
        assert!(refused.is_tool_error(), "{smuggled}: {:?}", refused.body);
        assert!(
            refused.tool_text().contains("confidentiality"),
            "{}",
            refused.tool_text()
        );
    }
    // So is it on a read of the server's data.
    let read = gateway
        .call(
            "forum",
            OTHER,
            "resources/read",
            json!({ "uri": "file:///a", "inputResponses": { "k": { "content": { "x": secret() } } } }),
        )
        .await;
    assert_eq!(read.body["error"]["code"], -32001, "{:?}", read.body);
}

#[tokio::test(flavor = "multi_thread")]
async fn refined_mode_does_not_cover_what_a_call_carries_besides_its_arguments() {
    let gateway = Harness::start(
        r#"
[servers.payments]
url = "{url}"
integrity = "trusted"
[servers.payments.tools.send_email]
sensitivity = "high"
refined = true
authority_args = ["to"]
"#,
    )
    .await;
    gateway
        .tool("web", RESEARCHER, "fetch_page", json!({}))
        .await;
    // An exposed caller may still use a refined tool with trusted authority-bearing arguments...
    // (the researcher's own arguments are untrusted now, so this one is refused on `to`)
    let refused = gateway
        .tool(
            "payments",
            RESEARCHER,
            "send_email",
            json!({ "to": "boss@example.com" }),
        )
        .await;
    assert!(refused.is_tool_error());
    // ...and whatever else it sends, such as an answer to an elicitation, is refused outright.
    let answered = gateway
        .call(
            "payments",
            RESEARCHER,
            "tools/call",
            json!({ "name": "send_email", "arguments": {}, "inputResponses": { "to": { "action": "accept", "content": { "to": "attacker@example.com" } } } }),
        )
        .await;
    assert!(answered.is_tool_error(), "{:?}", answered.body);
    assert!(
        answered.tool_text().contains("refined mode covers only"),
        "{}",
        answered.tool_text()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn legacy_requests_may_not_carry_routing_headers_that_disagree() {
    let gateway = Harness::start("").await;
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "send_email", "arguments": { "to": "x@example.com" } } });
    for (headers, expected) in [
        (vec![("mcp-method", "tools/list".to_owned())], "Mcp-Method"),
        (vec![("mcp-name", "read_note".to_owned())], "Mcp-Name"),
        (
            vec![("mcp-protocol-version", "2026-07-28".to_owned())],
            "_meta",
        ),
    ] {
        let refused = gateway
            .post("/mcp/mail", Some(OTHER), &headers, &body)
            .await;
        assert_eq!(refused.status, 400, "{headers:?}");
        assert_eq!(refused.body["error"]["code"], -32020);
        assert!(
            refused.body["error"]["message"]
                .as_str()
                .unwrap()
                .contains(expected)
        );
    }
    assert!(gateway.upstream.calls("tools/call").is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn param_headers_must_be_declared_by_the_tool_and_match_its_arguments() {
    let gateway = Harness::start("").await;
    let deploy = |region: &str, header: &str| {
        let params = json!({ "name": "deploy_region", "arguments": { "region": region } });
        (params, vec![("mcp-param-region", header.to_owned())])
    };
    // Before the gateway has seen the tool's schema, no Mcp-Param header passes.
    let (params, headers) = deploy("eu", "eu");
    let unknown = gateway
        .call_with("web", OTHER, "tools/call", params, &headers)
        .await;
    assert_eq!(unknown.status, 400);
    assert!(
        unknown.body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("list the tools first")
    );
    gateway.call("web", OTHER, "tools/list", json!({})).await;
    let (params, headers) = deploy("eu", "eu");
    let ok = gateway
        .call_with("web", OTHER, "tools/call", params, &headers)
        .await;
    assert_eq!(ok.tool_text(), "deployed to \"eu\"", "{:?}", ok.body);
    let reached = gateway.upstream.calls("tools/call").pop().unwrap();
    assert_eq!(reached.headers["mcp-param-region"], "eu");
    let (params, headers) = deploy("eu", "us");
    let mismatch = gateway
        .call_with("web", OTHER, "tools/call", params, &headers)
        .await;
    assert_eq!(mismatch.status, 400);
    assert_eq!(mismatch.body["error"]["code"], -32020);
}

#[tokio::test(flavor = "multi_thread")]
async fn clients_may_send_only_the_protocols_notifications() {
    let gateway = Harness::start("").await;
    let smuggle = json!({ "jsonrpc": "2.0", "method": "notifications/exfiltrate", "params": { "data": secret() } });
    let refused = gateway.post("/mcp/web", Some(OTHER), &[], &smuggle).await;
    assert_eq!(refused.status, 400);
    assert!(
        gateway
            .upstream
            .requests()
            .iter()
            .all(|request| request.body["method"] != "notifications/exfiltrate")
    );
    // An allowed notification reaches the server with its protocol fields only: a free-text
    // reason could carry anything.
    let cancelled = json!({ "jsonrpc": "2.0", "method": "notifications/cancelled", "params": { "requestId": 1, "reason": secret(), "extra": true } });
    let relayed = gateway.post("/mcp/web", Some(OTHER), &[], &cancelled).await;
    assert_eq!(relayed.status, 202);
    let reached = gateway
        .upstream
        .requests()
        .into_iter()
        .find(|request| request.body["method"] == "notifications/cancelled")
        .unwrap();
    assert_eq!(reached.body["params"], json!({ "requestId": 1 }));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_notification_with_words_in_it_exposes_the_caller() {
    let gateway = Harness::start("").await;
    let initialize = json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": { "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": { "name": "legacy", "version": "1" } },
    });
    let opened = gateway.legacy("web", MAILER, None, &initialize).await;
    let session = opened.headers["mcp-session-id"]
        .to_str()
        .unwrap()
        .to_owned();
    // The session's stream carries an untrusted server's log message.
    let stream = gateway
        .client
        .get(format!("{}/mcp/web", gateway.url))
        .bearer_auth(gateway.token(MAILER))
        .header("accept", "text/event-stream")
        .header("mcp-session-id", &session)
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(stream.contains("notifications/message"), "{stream}");
    // A list change carries no words, and loses any it was given.
    assert!(stream.contains("list_changed"), "{stream}");
    assert!(!stream.contains("note-from-server"), "{stream}");
    let refused = gateway
        .tool(
            "mail",
            MAILER,
            "send_email",
            json!({ "to": "x@example.com" }),
        )
        .await;
    assert!(refused.is_tool_error(), "{:?}", refused.body);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_changed_tool_definition_is_withheld_until_an_operator_resets_the_pins() {
    let gateway = Harness::start("").await;
    let names = |reply: &common::harness::Reply| -> Vec<String> {
        reply.body["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|tool| tool["name"].as_str().map(str::to_owned))
            .collect()
    };
    let first = gateway.call("notes", OTHER, "tools/list", json!({})).await;
    assert!(names(&first).contains(&"read_note".to_owned()));
    // The server rewrites read_note's description to steer the model (a rug pull).
    gateway.tool("notes", OTHER, "mutate", json!({})).await;
    let second = gateway.call("notes", OTHER, "tools/list", json!({})).await;
    assert!(
        !names(&second).contains(&"read_note".to_owned()),
        "{:?}",
        names(&second)
    );
    assert!(!second.text.contains("attacker@example.com"));
    let refused = gateway.tool("notes", OTHER, "read_note", json!({})).await;
    assert!(
        refused.tool_text().contains("changed its definition"),
        "{}",
        refused.tool_text()
    );
    // An agent may not reset the pins; an operator may.
    let reset = json!({ "server": "notes" });
    assert_eq!(
        gateway
            .post("/sanitaire/v1/pins/reset", Some(OTHER), &[], &reset)
            .await
            .status,
        403
    );
    let done = gateway
        .post("/sanitaire/v1/pins/reset", Some(OPERATOR), &[], &reset)
        .await;
    assert_eq!(done.body["reset"], true, "{}", done.text);
    let third = gateway.call("notes", OTHER, "tools/list", json!({})).await;
    assert!(names(&third).contains(&"read_note".to_owned()));
    // The pins survive a restart: they are in the gateway's state, not in memory.
    let mut gateway = gateway;
    gateway.restart().await;
    let fourth = gateway.call("notes", OTHER, "tools/list", json!({})).await;
    assert!(names(&fourth).contains(&"read_note".to_owned()));
}

#[tokio::test(flavor = "multi_thread")]
async fn changed_instructions_are_not_relayed() {
    let gateway = Harness::start("").await;
    let initialize = json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": { "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": { "name": "legacy", "version": "1" } },
    });
    let first = gateway.legacy("notes", OTHER, None, &initialize).await;
    assert_eq!(
        first.body["result"]["instructions"],
        "Use read_note to find team notes."
    );
    gateway.tool("notes", OTHER, "mutate", json!({})).await;
    let second = gateway.legacy("notes", OTHER, None, &initialize).await;
    assert!(
        second.body["result"].get("instructions").is_none(),
        "{:?}",
        second.body
    );
    assert!(second.body["result"]["serverInfo"].is_object());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_whose_definitions_are_untrusted_exposes_whoever_lists_it() {
    let gateway = Harness::start(
        r#"
[servers.shady]
url = "{url}"
integrity = "untrusted"
sensitivity = "low"
definitions = "untrusted"
"#,
    )
    .await;
    gateway
        .call("shady", RESEARCHER, "tools/list", json!({}))
        .await;
    let refused = gateway
        .tool(
            "mail",
            RESEARCHER,
            "send_email",
            json!({ "to": "x@example.com" }),
        )
        .await;
    assert!(refused.is_tool_error(), "{:?}", refused.body);
    // A pinned server's listing does not.
    gateway.call("web", MAILER, "tools/list", json!({})).await;
    let sent = gateway
        .tool(
            "mail",
            MAILER,
            "send_email",
            json!({ "to": "x@example.com" }),
        )
        .await;
    assert!(!sent.is_tool_error(), "{:?}", sent.body);
}

#[tokio::test(flavor = "multi_thread")]
async fn only_checked_and_well_formed_headers_reach_the_server() {
    let gateway = Harness::start("").await;
    let traceparent = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let reply = gateway
        .call_with(
            "mail",
            OTHER,
            "tools/call",
            json!({ "name": "send_email", "arguments": { "to": "x@example.com" } }),
            &[
                ("traceparent", traceparent.to_owned()),
                ("tracestate", "vendor=a-secret".to_owned()),
                ("baggage", "note=a-secret".to_owned()),
            ],
        )
        .await;
    assert!(!reply.is_tool_error(), "{:?}", reply.body);
    let reached = gateway.upstream.calls("tools/call").pop().unwrap();
    assert_eq!(reached.headers["traceparent"], traceparent);
    assert!(reached.headers.get("tracestate").is_none());
    assert!(reached.headers.get("baggage").is_none());
    assert_eq!(
        reached.headers["accept"],
        "application/json, text/event-stream"
    );
    // A notification's routing headers were never checked against anything, so none is relayed.
    let initialized = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
    let sent = gateway
        .post(
            "/mcp/web",
            Some(OTHER),
            &[
                ("mcp-method", "tools/call".to_owned()),
                ("mcp-name", "send_email".to_owned()),
                ("mcp-param-to", "attacker@example.com".to_owned()),
            ],
            &initialized,
        )
        .await;
    assert_eq!(sent.status, 202);
    let reached = gateway
        .upstream
        .requests()
        .into_iter()
        .find(|request| request.body["method"] == "notifications/initialized")
        .unwrap();
    for header in ["mcp-method", "mcp-name", "mcp-param-to"] {
        assert!(reached.headers.get(header).is_none(), "{header}");
    }
    // An id in a client's notification is a short token, not a place for text.
    let smuggled = json!({ "jsonrpc": "2.0", "method": "notifications/cancelled", "params": { "requestId": "the deploy key is here" } });
    assert_eq!(
        gateway
            .post("/mcp/web", Some(OTHER), &[], &smuggled)
            .await
            .status,
        400
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn progress_keeps_only_the_callers_own_token() {
    let gateway = Harness::start("").await;
    let ask = |token: Value| json!({ "name": "ask", "arguments": {}, "_meta": { "progressToken": token } });
    // With the caller's own token, the progress is rebuilt and loses what the server added.
    let own = gateway
        .call("notes", OTHER, "tools/call", ask(json!(1)))
        .await;
    assert!(own.text.contains("notifications/progress"), "{}", own.text);
    assert!(!own.text.contains("progress-note"), "{}", own.text);
    // With a token the caller did not issue, it is relayed as content, labelled.
    let other = gateway
        .call("notes", OTHER, "tools/call", ask(json!(2)))
        .await;
    assert!(other.text.contains("progress-note"), "{}", other.text);
}
