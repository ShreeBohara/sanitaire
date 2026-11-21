//! A gateway in front of the mock server, and callers that prove SPIFFE identities to it.

use std::net::SocketAddr;

use reqwest::header::HeaderMap;
use sanitaire_gateway::{
    config::Config,
    mcp,
    server::{App, Running, start},
};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;

use super::{
    pki::{Authority, now_secs},
    upstream::MockServer,
};

pub(crate) const GATEWAY: &str = "spiffe://example.org/sanitaire/gateway";
pub(crate) const RESEARCHER: &str = "spiffe://example.org/agent/researcher";
pub(crate) const MAILER: &str = "spiffe://example.org/agent/mailer";
pub(crate) const OTHER: &str = "spiffe://example.org/agent/other";
pub(crate) const PEP: &str = "spiffe://example.org/pep/contextforge";
pub(crate) const OPERATOR: &str = "spiffe://example.org/ops/alice";
pub(crate) const MAIL_TOKEN: &str = "gateway-secret-token";

/// What came back.
#[derive(Debug)]
pub(crate) struct Reply {
    pub(crate) status: u16,
    pub(crate) headers: HeaderMap,
    pub(crate) body: Value,
    pub(crate) text: String,
}

impl Reply {
    /// The text of a tool result's first content block.
    pub(crate) fn tool_text(&self) -> String {
        self.body["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    }

    /// Whether this is a tool error result.
    pub(crate) fn is_tool_error(&self) -> bool {
        self.body["result"]["isError"] == true
    }
}

pub(crate) struct Harness {
    pub(crate) url: String,
    pub(crate) running: Option<Running>,
    pub(crate) home: TempDir,
    pub(crate) authority: Authority,
    pub(crate) upstream: MockServer,
    pub(crate) client: reqwest::Client,
    pub(crate) config: String,
    next_id: std::sync::atomic::AtomicU64,
}

impl Harness {
    pub(crate) async fn start(extra: &str) -> Self {
        Self::start_with(extra, &[], "").await
    }

    /// A gateway whose trust domain trusts `kernels` for delegations, with `gateway` lines added to
    /// its `[gateway]` table.
    pub(crate) async fn start_with(extra: &str, kernels: &[String], gateway: &str) -> Self {
        let gateway = gateway.to_owned();
        Self::start_custom(extra, kernels, move |_, _| gateway).await
    }

    /// A gateway whose `[gateway]` lines `gateway` writes, given the trust domain's authority and
    /// the state directory.
    pub(crate) async fn start_custom(
        extra: &str,
        kernels: &[String],
        gateway: impl FnOnce(&Authority, &std::path::Path) -> String,
    ) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let upstream = MockServer::start().await;
        let home = tempfile::tempdir().unwrap();
        let authority = Authority::new("example.org");
        let gateway = gateway(&authority, home.path());
        let bundle = authority.write_bundle(home.path());
        let token = home.path().join("mail-token");
        std::fs::write(&token, format!("{MAIL_TOKEN}\n")).unwrap();
        let url = &upstream.url;
        let extra = extra.replace("{url}", url);
        let config = format!(
            r#"
[gateway]
id = "{GATEWAY}"
listen = "127.0.0.1:0"
{gateway}

[trust_domains."example.org"]
bundle = "{bundle}"
kernels = {kernels:?}

[authzen]
clients = ["{PEP}"]

[admin]
callers = ["{OPERATOR}"]

[servers.web]
url = "{url}"
integrity = "untrusted"
sensitivity = "low"
input = ["elicitation"]

[servers.notes]
url = "{url}"
integrity = "trusted"
stateful = true
sensitivity = "low"
[servers.notes.tools.read_note]
effect = "read"
[servers.notes.tools.write_note]
effect = "write"

[servers.mail]
url = "{url}"
integrity = "trusted"
input = []
[servers.mail.credential]
file = "{token}"
[servers.mail.tools.send_email]
sensitivity = "high"

{extra}
"#,
            bundle = bundle.display(),
            token = token.display(),
        );
        let mut harness = Self {
            url: String::new(),
            running: None,
            home,
            authority,
            upstream,
            client: reqwest::Client::builder().no_proxy().build().unwrap(),
            config,
            next_id: std::sync::atomic::AtomicU64::new(1),
        };
        harness.boot().await;
        harness
    }

    async fn boot(&mut self) {
        let config = Config::parse(&self.config).unwrap();
        let app = App::new(config, self.home.path()).unwrap();
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .unwrap();
        let running = start(app, Some(listener)).await.unwrap();
        self.url = format!("http://{}", running.addr);
        self.running = Some(running);
    }

    /// Stops the gateway and starts it again from its state on disk.
    pub(crate) async fn restart(&mut self) {
        if let Some(running) = self.running.take() {
            running.stop().await;
        }
        // The old gateway's connections may hold its state for a moment.
        for _ in 0..50 {
            let config = Config::parse(&self.config).unwrap();
            if let Ok(app) = App::new(config, self.home.path()) {
                let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
                    .await
                    .unwrap();
                let running = start(app, Some(listener)).await.unwrap();
                self.url = format!("http://{}", running.addr);
                self.running = Some(running);
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("the gateway did not restart");
    }

    pub(crate) fn token(&self, id: &str) -> String {
        self.authority.jwt_svid(id, GATEWAY, now_secs())
    }

    fn id(&self) -> u64 {
        self.next_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    }

    /// Posts a body to a route, as `caller` if given, with extra headers.
    pub(crate) async fn post(
        &self,
        path: &str,
        caller: Option<&str>,
        headers: &[(&str, String)],
        body: &Value,
    ) -> Reply {
        let mut request = self
            .client
            .post(format!("{}{path}", self.url))
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .body(body.to_string());
        if let Some(caller) = caller {
            request = request.bearer_auth(self.token(caller));
        }
        for (name, value) in headers {
            request = request.header(*name, value);
        }
        reply(request.send().await.unwrap()).await
    }

    /// A modern (2026-07-28) request, with its `_meta` and routing headers.
    pub(crate) async fn call(
        &self,
        server: &str,
        caller: &str,
        method: &str,
        params: Value,
    ) -> Reply {
        self.call_with(server, caller, method, params, &[]).await
    }

    pub(crate) async fn call_with(
        &self,
        server: &str,
        caller: &str,
        method: &str,
        params: Value,
        extra: &[(&str, String)],
    ) -> Reply {
        let mut params = params.as_object().cloned().unwrap_or_default();
        let meta = params
            .entry("_meta")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .unwrap();
        meta.insert(mcp::META_VERSION.to_owned(), json!(mcp::MODERN_VERSION));
        meta.entry(mcp::META_CAPABILITIES.to_owned())
            .or_insert_with(|| json!({}));
        meta.insert(
            "io.modelcontextprotocol/clientInfo".to_owned(),
            json!({ "name": "test", "version": "1" }),
        );
        let mut headers = vec![
            ("mcp-protocol-version", mcp::MODERN_VERSION.to_owned()),
            ("mcp-method", method.to_owned()),
        ];
        if let Some(name) = mcp::name_of(method, &params) {
            headers.push(("mcp-name", name));
        }
        headers.extend(extra.iter().cloned());
        let body = json!({ "jsonrpc": "2.0", "id": self.id(), "method": method, "params": params });
        self.post(&format!("/mcp/{server}"), Some(caller), &headers, &body)
            .await
    }

    /// A tools/call, modern.
    pub(crate) async fn tool(
        &self,
        server: &str,
        caller: &str,
        tool: &str,
        arguments: Value,
    ) -> Reply {
        self.call(
            server,
            caller,
            "tools/call",
            json!({ "name": tool, "arguments": arguments }),
        )
        .await
    }

    /// A legacy request in a session.
    pub(crate) async fn legacy(
        &self,
        server: &str,
        caller: &str,
        session: Option<&str>,
        body: &Value,
    ) -> Reply {
        let mut headers = vec![("mcp-protocol-version", "2025-11-25".to_owned())];
        if let Some(session) = session {
            headers.push(("mcp-session-id", session.to_owned()));
        }
        self.post(&format!("/mcp/{server}"), Some(caller), &headers, body)
            .await
    }

    pub(crate) async fn get(&self, path: &str, caller: Option<&str>) -> Reply {
        let mut request = self.client.get(format!("{}{path}", self.url));
        if let Some(caller) = caller {
            request = request.bearer_auth(self.token(caller));
        }
        reply(request.send().await.unwrap()).await
    }
}

pub(crate) async fn reply(response: reqwest::Response) -> Reply {
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let text = response.text().await.unwrap();
    let body = if headers
        .get("content-type")
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("text/event-stream"))
    {
        // The last event that answers a request.
        text.split("\n\n")
            .filter_map(|event| {
                let data: String = event
                    .lines()
                    .filter_map(|line| line.strip_prefix("data: "))
                    .collect();
                serde_json::from_str::<Value>(&data).ok()
            })
            .filter(|message| message.get("result").is_some() || message.get("error").is_some())
            .last()
            .unwrap_or(Value::Null)
    } else {
        serde_json::from_str(&text).unwrap_or(Value::Null)
    };
    Reply {
        status,
        headers,
        body,
        text,
    }
}
