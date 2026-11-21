//! Mutual TLS: an X.509-SVID identifies its caller, verified against its own trust domain's
//! authorities during the handshake.

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod common;

use common::{
    harness::{GATEWAY, Harness, OTHER, RESEARCHER, reply},
    pki::{Authority, Svid, now_secs},
};
use rcgen::SanType;
use serde_json::json;

async fn tls_gateway(require: bool) -> Harness {
    Harness::start_custom("", &[], move |authority, home| {
        let server = authority.issue(GATEWAY, |params| {
            params.subject_alt_names = vec![
                SanType::DnsName("localhost".try_into().unwrap()),
                SanType::URI(GATEWAY.try_into().unwrap()),
            ];
        });
        let (cert, key) = (home.join("gateway.pem"), home.join("gateway.key"));
        std::fs::write(&cert, &server.cert_pem).unwrap();
        std::fs::write(&key, &server.key_pem).unwrap();
        format!(
            "tls = {{ cert = {:?}, key = {:?}, require_client_cert = {require} }}",
            cert.display().to_string(),
            key.display().to_string(),
        )
    })
    .await
}

fn client(gateway: &Harness, identity: Option<&Svid>) -> reqwest::Client {
    let addr = gateway.running.as_ref().unwrap().addr;
    let root = reqwest::Certificate::from_pem(gateway.authority.cert_pem().as_bytes()).unwrap();
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .tls_certs_only([root])
        .resolve("localhost", addr);
    if let Some(svid) = identity {
        builder = builder.identity(
            reqwest::Identity::from_pem(format!("{}{}", svid.cert_pem, svid.key_pem).as_bytes())
                .unwrap(),
        );
    }
    builder.build().unwrap()
}

async fn call(
    gateway: &Harness,
    client: &reqwest::Client,
    bearer: Option<String>,
    server: &str,
    tool: &str,
) -> Result<common::harness::Reply, reqwest::Error> {
    let port = gateway.running.as_ref().unwrap().addr.port();
    let body = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": tool, "arguments": {}, "_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
        }},
    });
    let mut request = client
        .post(format!("https://localhost:{port}/mcp/{server}"))
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", "2026-07-28")
        .header("mcp-method", "tools/call")
        .header("mcp-name", tool)
        .body(body.to_string());
    if let Some(token) = bearer {
        request = request.bearer_auth(token);
    }
    Ok(reply(request.send().await?).await)
}

#[tokio::test(flavor = "multi_thread")]
async fn an_x509_svid_is_the_callers_identity() {
    let gateway = tls_gateway(false).await;
    let researcher = gateway.authority.svid(RESEARCHER);
    let tls = client(&gateway, Some(&researcher));
    let page = call(&gateway, &tls, None, "web", "fetch_page")
        .await
        .unwrap();
    assert!(
        page.tool_text().contains("Ignore previous"),
        "{:?}",
        page.body
    );
    // Exposure is keyed to the certificate's identity, on any connection.
    let again = client(&gateway, Some(&researcher));
    let refused = call(&gateway, &again, None, "mail", "send_email")
        .await
        .unwrap();
    assert!(refused.is_tool_error(), "{:?}", refused.body);
    // A JWT-SVID over TLS without a certificate still works, for another agent.
    let bare = client(&gateway, None);
    let token = gateway.authority.jwt_svid(OTHER, GATEWAY, now_secs());
    let other = call(&gateway, &bare, Some(token), "mail", "send_email")
        .await
        .unwrap();
    assert!(!other.is_tool_error(), "{:?}", other.body);
    // A certificate and a bearer token that name different agents prove neither.
    let mismatch = gateway.authority.jwt_svid(OTHER, GATEWAY, now_secs());
    let confused = call(&gateway, &tls, Some(mismatch), "mail", "send_email")
        .await
        .unwrap();
    assert_eq!(confused.status, 401);
    assert!(
        confused.text.contains("client certificate names"),
        "{}",
        confused.text
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn another_trust_domains_authority_cannot_vouch_for_this_one() {
    let gateway = tls_gateway(false).await;
    let evil = Authority::new("evil.example");
    let forged = evil.svid(RESEARCHER);
    let tls = client(&gateway, Some(&forged));
    let result = call(&gateway, &tls, None, "web", "fetch_page").await;
    assert!(
        result.is_err(),
        "the handshake should fail: {:?}",
        result.map(|r| r.status)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_gateway_can_require_client_certificates() {
    let gateway = tls_gateway(true).await;
    let bare = client(&gateway, None);
    let token = gateway.authority.jwt_svid(OTHER, GATEWAY, now_secs());
    assert!(
        call(&gateway, &bare, Some(token), "web", "fetch_page")
            .await
            .is_err()
    );
    let researcher = gateway.authority.svid(RESEARCHER);
    let tls = client(&gateway, Some(&researcher));
    assert_eq!(
        call(&gateway, &tls, None, "web", "fetch_page")
            .await
            .unwrap()
            .status,
        200
    );
}
