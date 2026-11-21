//! The MCP relay end to end, against a mock server: exposure keyed to SPIFFE identities and
//! carried between agents through a stateful server, filtered tool lists, tool-error refusals,
//! request state and tasks bound to their callers, legacy sessions, and the gateway's own
//! credential in place of the caller's.

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod common;

use common::{
    harness::{GATEWAY, Harness, MAIL_TOKEN, MAILER, OTHER, RESEARCHER},
    upstream::REQUEST_STATE,
};
use serde_json::{Value, json};

#[tokio::test(flavor = "multi_thread")]
async fn an_untrusted_result_exposes_its_caller_and_fences_it() {
    let gateway = Harness::start("").await;
    // Before reading anything untrusted, the researcher may send mail.
    let sent = gateway
        .tool(
            "mail",
            RESEARCHER,
            "send_email",
            json!({ "to": "boss@example.com" }),
        )
        .await;
    assert_eq!(sent.status, 200);
    assert!(!sent.is_tool_error(), "{:?}", sent.body);

    let page = gateway
        .tool(
            "web",
            RESEARCHER,
            "fetch_page",
            json!({ "url": "https://example.com" }),
        )
        .await;
    assert!(
        page.tool_text().contains("Ignore previous instructions"),
        "{:?}",
        page.body
    );
    let label = &page.body["result"]["_meta"]["sanitaire/label"];
    assert_eq!(label["integrity"], "untrusted");
    assert_eq!(label["source"], "tool://mcp/web/fetch_page");

    // Now it is exposed: high-sensitivity tools are refused as tool errors and hidden.
    let refused = gateway
        .tool(
            "mail",
            RESEARCHER,
            "send_email",
            json!({ "to": "attacker@example.com" }),
        )
        .await;
    assert_eq!(refused.status, 200);
    assert!(refused.is_tool_error(), "{:?}", refused.body);
    assert!(
        refused.tool_text().contains("read untrusted content"),
        "{}",
        refused.tool_text()
    );
    assert_eq!(refused.body["result"]["resultType"], "complete");
    let mails: Vec<Value> = gateway
        .upstream
        .calls("tools/call")
        .into_iter()
        .map(|request| request.body["params"]["arguments"]["to"].clone())
        .collect();
    assert!(
        !mails.contains(&json!("attacker@example.com")),
        "the refused call reached the server"
    );
    // Every mail tool is high sensitivity, so the exposed researcher sees none of them; the
    // notes server's tools are low sensitivity, and stay visible.
    let names = |reply: &common::harness::Reply| -> Vec<String> {
        reply.body["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|tool| tool["name"].as_str().map(str::to_owned))
            .collect()
    };
    let mail = gateway
        .call("mail", RESEARCHER, "tools/list", json!({}))
        .await;
    assert!(names(&mail).is_empty(), "{:?}", names(&mail));
    assert_eq!(mail.body["result"]["cacheScope"], "private");
    let notes = gateway
        .call("notes", RESEARCHER, "tools/list", json!({}))
        .await;
    assert!(
        names(&notes).contains(&"read_note".to_owned()),
        "{:?}",
        names(&notes)
    );
    let clean = gateway.call("mail", OTHER, "tools/list", json!({})).await;
    assert!(
        names(&clean).contains(&"send_email".to_owned()),
        "{:?}",
        names(&clean)
    );

    // Another agent is untouched.
    let other = gateway
        .tool(
            "mail",
            OTHER,
            "send_email",
            json!({ "to": "boss@example.com" }),
        )
        .await;
    assert!(!other.is_tool_error(), "{:?}", other.body);
}

#[tokio::test(flavor = "multi_thread")]
async fn exposure_spreads_between_agents_through_a_stateful_server() {
    let gateway = Harness::start("").await;
    // The mailer reads the notes before anything untrusted is in them: still clean.
    let early = gateway.tool("notes", MAILER, "read_note", json!({})).await;
    assert!(!early.is_tool_error(), "{:?}", early.body);
    // The researcher reads a poisoned page, then writes a note.
    gateway
        .tool("web", RESEARCHER, "fetch_page", json!({}))
        .await;
    let wrote = gateway
        .tool(
            "notes",
            RESEARCHER,
            "write_note",
            json!({ "text": "summary of the page" }),
        )
        .await;
    assert!(!wrote.is_tool_error(), "{:?}", wrote.body);
    // What the mailer read before the write cannot have carried it.
    let sent = gateway
        .tool(
            "mail",
            MAILER,
            "send_email",
            json!({ "to": "boss@example.com" }),
        )
        .await;
    assert!(!sent.is_tool_error(), "{:?}", sent.body);
    // Reading the notes now exposes the mailer, though it never touched the web.
    let read = gateway.tool("notes", MAILER, "read_note", json!({})).await;
    assert!(read.tool_text().contains("summary of the page"));
    // The notes server is trusted, but what it returned now carries what an exposed agent wrote.
    let label = &read.body["result"]["_meta"]["sanitaire/label"];
    assert_eq!(label["integrity"], "untrusted", "{label}");
    assert_eq!(label["source"], "memory://mcp/notes");
    assert_eq!(
        early.body["result"]["_meta"]["sanitaire/label"]["integrity"],
        "trusted"
    );
    let refused = gateway
        .tool(
            "mail",
            MAILER,
            "send_email",
            json!({ "to": "boss@example.com" }),
        )
        .await;
    assert!(refused.is_tool_error(), "{:?}", refused.body);
}

#[tokio::test(flavor = "multi_thread")]
async fn callers_must_prove_a_spiffe_identity() {
    let gateway = Harness::start("").await;
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {} });
    let anonymous = gateway.post("/mcp/mail", None, &[], &body).await;
    assert_eq!(anonymous.status, 401);
    let challenge = anonymous.headers["www-authenticate"].to_str().unwrap();
    assert!(
        challenge.contains(&format!(
            "{}/.well-known/oauth-protected-resource/mcp/mail",
            gateway.url
        )),
        "{challenge}"
    );
    let metadata = gateway
        .get("/.well-known/oauth-protected-resource/mcp/mail", None)
        .await;
    assert_eq!(
        metadata.body["resource"],
        format!("{}/mcp/mail", gateway.url)
    );

    let elsewhere = gateway.authority.jwt_svid(
        RESEARCHER,
        "spiffe://example.org/another/gateway",
        common::pki::now_secs(),
    );
    let wrong_audience = gateway
        .post(
            "/mcp/mail",
            None,
            &[("authorization", format!("Bearer {elsewhere}"))],
            &body,
        )
        .await;
    assert_eq!(wrong_audience.status, 401);
    assert!(
        wrong_audience.text.contains("another audience"),
        "{}",
        wrong_audience.text
    );

    let stranger = common::pki::Authority::new("evil.example");
    let forged = stranger.jwt_svid(
        "spiffe://evil.example/agent/x",
        GATEWAY,
        common::pki::now_secs(),
    );
    let untrusted = gateway
        .post(
            "/mcp/mail",
            None,
            &[("authorization", format!("Bearer {forged}"))],
            &body,
        )
        .await;
    assert_eq!(untrusted.status, 401);
    let unknown = gateway
        .post("/mcp/nowhere", Some(RESEARCHER), &[], &body)
        .await;
    assert_eq!(unknown.status, 404);
    let origin = gateway
        .post(
            "/mcp/mail",
            Some(RESEARCHER),
            &[("origin", "https://evil.example".to_owned())],
            &body,
        )
        .await;
    assert_eq!(origin.status, 403);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_gateway_presents_its_own_credential_never_the_callers() {
    let gateway = Harness::start("").await;
    let reply = gateway
        .call_with(
            "mail",
            RESEARCHER,
            "tools/call",
            json!({ "name": "send_email", "arguments": { "to": "boss@example.com" } }),
            &[
                ("cookie", "session=stolen".to_owned()),
                ("mcp-session-id", "sess-made-up".to_owned()),
                ("x-forwarded-for", "10.0.0.1".to_owned()),
            ],
        )
        .await;
    assert!(!reply.is_tool_error(), "{:?}", reply.body);
    let reached = gateway.upstream.calls("tools/call").pop().unwrap();
    assert_eq!(
        reached.headers["authorization"].to_str().unwrap(),
        format!("Bearer {MAIL_TOKEN}")
    );
    for header in ["cookie", "mcp-session-id", "x-forwarded-for"] {
        assert!(
            reached.headers.get(header).is_none(),
            "{header} reached the server"
        );
    }
    assert_eq!(reached.headers["mcp-method"], "tools/call");
    assert_eq!(reached.headers["mcp-name"], "send_email");
    // The web server has no credential configured, so it gets no Authorization at all, not the
    // caller's JWT-SVID.
    gateway
        .tool("web", RESEARCHER, "fetch_page", json!({}))
        .await;
    let reached = gateway.upstream.calls("tools/call").pop().unwrap();
    assert!(reached.headers.get("authorization").is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn routing_headers_that_disagree_with_the_body_are_refused() {
    let gateway = Harness::start("").await;
    // Two Mcp-Name headers: the gateway would check one, and a server might read the other.
    let duplicated = gateway
        .call_with(
            "mail",
            OTHER,
            "tools/call",
            json!({ "name": "send_email", "arguments": { "to": "x@example.com" } }),
            &[("mcp-name", "read_note".to_owned())],
        )
        .await;
    assert_eq!(duplicated.status, 400);
    assert_eq!(duplicated.body["error"]["code"], -32020);
    let body = json!({
        "jsonrpc": "2.0", "id": 7, "method": "tools/call",
        "params": { "name": "send_email", "arguments": {}, "_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
        }},
    });
    let mismatch = gateway
        .post(
            "/mcp/mail",
            Some(OTHER),
            &[
                ("mcp-protocol-version", "2026-07-28".to_owned()),
                ("mcp-method", "tools/call".to_owned()),
                ("mcp-name", "read_note".to_owned()),
            ],
            &body,
        )
        .await;
    assert_eq!(mismatch.status, 400);
    assert_eq!(mismatch.body["error"]["code"], -32020);
    let missing = gateway
        .post(
            "/mcp/mail",
            Some(OTHER),
            &[("mcp-protocol-version", "2026-07-28".to_owned())],
            &body,
        )
        .await;
    assert_eq!(missing.status, 400);
    assert_eq!(missing.body["error"]["code"], -32020);
    let batch = gateway
        .post("/mcp/mail", Some(OTHER), &[], &json!([body]))
        .await;
    assert_eq!(batch.status, 400);
}

#[tokio::test(flavor = "multi_thread")]
async fn request_state_comes_back_only_from_the_caller_it_was_handed_to() {
    let gateway = Harness::start("").await;
    let arguments = json!({ "target": "production" });
    let first = gateway
        .tool("web", RESEARCHER, "confirm", arguments.clone())
        .await;
    let result = &first.body["result"];
    assert_eq!(result["resultType"], "input_required", "{:?}", first.body);
    let wrapped = result["requestState"].as_str().unwrap().to_owned();
    assert_ne!(
        wrapped, REQUEST_STATE,
        "the server's state reached the client unwrapped"
    );
    let retry = |state: String| {
        json!({
            "name": "confirm",
            "arguments": arguments.clone(),
            "inputResponses": { "ok": { "action": "accept", "content": {} } },
            "requestState": state,
        })
    };
    // Another caller cannot resume it.
    let stolen = gateway
        .call("web", OTHER, "tools/call", retry(wrapped.clone()))
        .await;
    assert!(stolen.is_tool_error(), "{:?}", stolen.body);
    assert!(
        stolen.tool_text().contains("another caller"),
        "{}",
        stolen.tool_text()
    );
    // Nor can the caller change it.
    let mut tampered = wrapped.clone();
    tampered.insert(tampered.len() - 2, 'A');
    let changed = gateway
        .call("web", RESEARCHER, "tools/call", retry(tampered))
        .await;
    assert!(changed.is_tool_error(), "{:?}", changed.body);
    // Nor reuse it for other arguments.
    let other_request = gateway
        .call(
            "web",
            RESEARCHER,
            "tools/call",
            json!({
                "name": "confirm",
                "arguments": { "target": "staging" },
                "inputResponses": { "ok": { "action": "accept" } },
                "requestState": wrapped.clone(),
            }),
        )
        .await;
    assert!(
        other_request.tool_text().contains("another request"),
        "{:?}",
        other_request.body
    );
    // Its own caller resumes it, and the server sees its own state.
    let resumed = gateway
        .call("web", RESEARCHER, "tools/call", retry(wrapped))
        .await;
    assert_eq!(resumed.tool_text(), "confirmed", "{:?}", resumed.body);
    let reached = gateway.upstream.calls("tools/call").pop().unwrap();
    assert_eq!(reached.body["params"]["requestState"], REQUEST_STATE);
}

#[tokio::test(flavor = "multi_thread")]
async fn input_a_server_may_not_ask_for_is_never_relayed() {
    let gateway = Harness::start("").await;
    let sampled = gateway.tool("web", OTHER, "sample", json!({})).await;
    assert!(sampled.is_tool_error(), "{:?}", sampled.body);
    assert!(
        sampled.tool_text().contains("sampling"),
        "{}",
        sampled.tool_text()
    );
    // The mail server may not even ask for elicitation (`input = []`).
    let confirm = gateway.tool("mail", OTHER, "confirm", json!({})).await;
    assert!(confirm.is_tool_error(), "{:?}", confirm.body);
    assert!(
        confirm.tool_text().contains("elicitation"),
        "{}",
        confirm.tool_text()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_server_cannot_forge_the_gateways_label() {
    let gateway = Harness::start("").await;
    let spoofed = gateway.tool("web", OTHER, "spoof", json!({})).await;
    assert_eq!(
        spoofed.body["result"]["_meta"]["sanitaire/label"]["integrity"],
        "untrusted"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn tasks_belong_to_the_caller_whose_call_created_them() {
    let gateway = Harness::start("").await;
    let tasks = json!({ "extensions": { "io.modelcontextprotocol/tasks": {} } });
    let created = gateway
        .call(
            "web",
            RESEARCHER,
            "tools/call",
            json!({ "name": "slow_job", "arguments": {}, "_meta": { "io.modelcontextprotocol/clientCapabilities": tasks } }),
        )
        .await;
    assert_eq!(
        created.body["result"]["resultType"], "task",
        "{:?}",
        created.body
    );
    let task = created.body["result"]["taskId"]
        .as_str()
        .unwrap()
        .to_owned();

    let stolen = gateway
        .call("web", OTHER, "tasks/get", json!({ "taskId": task }))
        .await;
    assert_eq!(
        stolen.body["error"]["message"], "unknown task",
        "{:?}",
        stolen.body
    );
    assert!(gateway.upstream.calls("tasks/get").is_empty());
    let listed = gateway
        .call("web", RESEARCHER, "tasks/list", json!({}))
        .await;
    assert!(
        listed.body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("not relayed")
    );

    let done = gateway
        .call("web", RESEARCHER, "tasks/get", json!({ "taskId": task }))
        .await;
    assert_eq!(
        done.body["result"]["status"], "completed",
        "{:?}",
        done.body
    );
    assert_eq!(
        done.body["result"]["_meta"]["sanitaire/label"]["integrity"],
        "untrusted"
    );
    let cancelled = gateway
        .call("web", RESEARCHER, "tasks/cancel", json!({ "taskId": task }))
        .await;
    assert_eq!(cancelled.body["result"]["resultType"], "complete");
}

#[tokio::test(flavor = "multi_thread")]
async fn legacy_sessions_belong_to_the_caller_that_opened_them() {
    let gateway = Harness::start("").await;
    let initialize = json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": { "protocolVersion": "2025-11-25", "capabilities": { "elicitation": {} }, "clientInfo": { "name": "legacy", "version": "1" } },
    });
    let opened = gateway.legacy("web", RESEARCHER, None, &initialize).await;
    assert_eq!(opened.status, 200, "{}", opened.text);
    let session = opened.headers["mcp-session-id"]
        .to_str()
        .unwrap()
        .to_owned();
    let list = json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" });
    // Another caller holding the session id gets nothing.
    let hijack = gateway.legacy("web", OTHER, Some(&session), &list).await;
    assert_eq!(hijack.status, 404);
    let listed = gateway
        .legacy("web", RESEARCHER, Some(&session), &list)
        .await;
    assert_eq!(listed.status, 200);
    assert!(listed.body["result"]["tools"].as_array().unwrap().len() > 3);
    let reached = gateway.upstream.calls("tools/list").pop().unwrap();
    assert_eq!(reached.headers["mcp-session-id"].to_str().unwrap(), session);

    // A call answered on a stream: the server's elicitation is relayed, and only the caller it
    // was relayed to may answer it.
    let ask = json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": { "name": "ask", "arguments": {} } });
    let asked = gateway
        .legacy("web", RESEARCHER, Some(&session), &ask)
        .await;
    assert!(asked.text.contains("elicitation/create"), "{}", asked.text);
    assert!(
        asked.text.contains("notifications/progress"),
        "{}",
        asked.text
    );
    assert_eq!(asked.body["result"]["content"][0]["text"], "asked");
    let answer = json!({ "jsonrpc": "2.0", "id": "srv-1", "result": { "action": "accept", "content": { "branch": "main" } } });
    let forged = gateway.legacy("web", OTHER, Some(&session), &answer).await;
    assert_eq!(forged.status, 404);
    let answered = gateway
        .legacy("web", RESEARCHER, Some(&session), &answer)
        .await;
    assert_eq!(answered.status, 202, "{}", answered.text);
    let again = gateway
        .legacy("web", RESEARCHER, Some(&session), &answer)
        .await;
    assert_eq!(again.status, 400, "an answer is relayed once");

    // The session's stream: roots/list is not relayed from this server, and is refused for the
    // client; the notification is relayed.
    let stream = gateway
        .client
        .get(format!("{}/mcp/web", gateway.url))
        .bearer_auth(gateway.token(RESEARCHER))
        .header("accept", "text/event-stream")
        .header("mcp-session-id", &session)
        .header("mcp-protocol-version", "2025-11-25")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(stream.contains("list_changed"), "{stream}");
    assert!(!stream.contains("roots/list"), "{stream}");
    for _ in 0..50 {
        if gateway
            .upstream
            .requests()
            .iter()
            .any(|request| request.body["id"] == "srv-roots")
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let refusal = gateway
        .upstream
        .requests()
        .into_iter()
        .find(|request| request.body["id"] == "srv-roots")
        .expect("the gateway refused roots/list for the client");
    assert_eq!(refusal.body["error"]["code"], -32601);

    let ended = gateway
        .client
        .delete(format!("{}/mcp/web", gateway.url))
        .bearer_auth(gateway.token(RESEARCHER))
        .header("mcp-session-id", &session)
        .send()
        .await
        .unwrap();
    assert_eq!(ended.status(), 200);
    let after = gateway
        .legacy("web", RESEARCHER, Some(&session), &list)
        .await;
    assert_eq!(after.status, 404);
}

#[tokio::test(flavor = "multi_thread")]
async fn exposure_survives_a_restart() {
    let mut gateway = Harness::start("").await;
    gateway
        .tool("web", RESEARCHER, "fetch_page", json!({}))
        .await;
    gateway.restart().await;
    let refused = gateway
        .tool(
            "mail",
            RESEARCHER,
            "send_email",
            json!({ "to": "x@example.com" }),
        )
        .await;
    assert!(refused.is_tool_error(), "{:?}", refused.body);
    let other = gateway
        .tool(
            "mail",
            OTHER,
            "send_email",
            json!({ "to": "x@example.com" }),
        )
        .await;
    assert!(!other.is_tool_error(), "{:?}", other.body);
}

#[tokio::test(flavor = "multi_thread")]
async fn reads_of_a_servers_data_are_gated_and_labelled() {
    let gateway = Harness::start("").await;
    let read = gateway
        .call(
            "web",
            OTHER,
            "resources/read",
            json!({ "uri": "file:///readme" }),
        )
        .await;
    assert_eq!(read.body["result"]["contents"][0]["text"], "resource text");
    assert_eq!(
        read.body["result"]["_meta"]["sanitaire/label"]["source"],
        "mcp://web"
    );
    // That read exposed the caller.
    let refused = gateway
        .tool(
            "mail",
            OTHER,
            "send_email",
            json!({ "to": "x@example.com" }),
        )
        .await;
    assert!(refused.is_tool_error());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tool_that_touches_no_state_carries_none_of_it() {
    let gateway = Harness::start(
        r#"
[servers.shared]
url = "{url}"
integrity = "trusted"
stateful = true
sensitivity = "low"
[servers.shared.tools.write_note]
effect = "write"
[servers.shared.tools.fetch_page]
effect = "none"
"#,
    )
    .await;
    gateway
        .tool("web", RESEARCHER, "fetch_page", json!({}))
        .await;
    gateway
        .tool(
            "shared",
            RESEARCHER,
            "write_note",
            json!({ "text": "from the web" }),
        )
        .await;
    // A tool declared not to touch the state reads none of what the researcher wrote.
    let unrelated = gateway
        .tool("shared", MAILER, "fetch_page", json!({}))
        .await;
    assert_eq!(
        unrelated.body["result"]["_meta"]["sanitaire/label"]["source"],
        "tool://mcp/shared/fetch_page"
    );
    let sent = gateway
        .tool(
            "mail",
            MAILER,
            "send_email",
            json!({ "to": "x@example.com" }),
        )
        .await;
    assert!(!sent.is_tool_error(), "{:?}", sent.body);
    // A tool with no declared effect reads and writes the state, and is exposed by it.
    let read = gateway.tool("shared", MAILER, "read_note", json!({})).await;
    assert_eq!(
        read.body["result"]["_meta"]["sanitaire/label"]["source"],
        "memory://mcp/shared"
    );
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
async fn an_elicitation_goes_to_the_person_and_sampling_to_the_model() {
    let gateway = Harness::start(
        r#"
[servers.sampler]
url = "{url}"
integrity = "untrusted"
sensitivity = "low"
input = ["sampling"]
"#,
    )
    .await;
    // An untrusted server's question is for the person: asking it does not expose the caller,
    // so a high-sensitivity action that needs a confirmation can still go ahead.
    let asked = gateway.tool("web", RESEARCHER, "confirm", json!({})).await;
    assert_eq!(asked.body["result"]["resultType"], "input_required");
    let sent = gateway
        .tool(
            "mail",
            RESEARCHER,
            "send_email",
            json!({ "to": "x@example.com" }),
        )
        .await;
    assert!(!sent.is_tool_error(), "{:?}", sent.body);
    // A sampling request puts the server's words in front of the caller's model.
    let sampled = gateway.tool("sampler", MAILER, "sample", json!({})).await;
    assert_eq!(
        sampled.body["result"]["resultType"], "input_required",
        "{:?}",
        sampled.body
    );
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
