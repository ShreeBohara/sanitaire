//! Credentials per caller, issued by the broker through the gateway's ledger (ADR-0019): each
//! caller gets its own, the gateway presents it upstream, and when the caller is exposed the
//! broker revokes it and a probe shows it dead, recorded in the gateway's log with a receipt.
//! Callers can also trade delegation tokens for credentials (RFC 8693) at `/oauth2/token`.
//! The backend is the broker's mock OpenBao, which keeps real token state.

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod common;

#[path = "../../broker/tests/support/mod.rs"]
mod broker_support;

use std::{
    collections::BTreeMap,
    path::Path,
    time::{Duration, Instant},
};

use broker_support::{BROKER_TOKEN, MockBao};
use common::harness::{Harness, MAILER, OPERATOR, OTHER, RESEARCHER};
use sanitaire_broker::{
    exchange::{ACCESS_TOKEN_TYPE, DELEGATION_TOKEN_TYPE, GRANT_TYPE},
    ledger::Ledger,
    receipt::{Bundle, verify},
};
use sanitaire_gateway::{
    config::Config,
    credentials,
    gate::{Catalog, Gate, Source},
    server::kernel_config,
};
use sanitaire_guard::store::Store;
use sanitaire_kernel::Kernel;
use sanitaire_schema::{
    ClockConfig, Confidentiality, EdgeKind, Grant, Integrity, KernelConfig, NodeId, NodeKind,
};
use serde_json::{Value, json};

/// A server whose credential is each caller's own, from the broker.
const VAULT: &str = r#"
[servers.vault]
url = "{url}"
integrity = "trusted"
sensitivity = "low"
[servers.vault.credential]
broker = "reports"

[broker]
exchange = ["reports"]
"#;

fn private_file(path: &Path, contents: &[u8]) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, contents).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}

/// A broker in the gateway's state directory, minting from the mock OpenBao at `bao`.
fn broker_toml(home: &Path, bao: &str) {
    let token = home.join("broker/openbao.token");
    private_file(&token, BROKER_TOKEN.as_bytes());
    std::fs::write(
        home.join("broker.toml"),
        format!(
            r#"
[backends.bao]
kind = "openbao"
address = "{bao}"
token_file = '{token}'

[credentials.reports]
backend = "bao"
policies = ["reports-read"]
ttl = "15m"

[credentials.reports-low]
backend = "bao"
policies = ["reports-read"]
sensitivity = "low"

[revocation]
budget = "3s"
"#,
            token = token.display()
        ),
    )
    .unwrap();
}

async fn start(kernels: &[String]) -> (Harness, MockBao) {
    let bao = MockBao::start();
    let url = bao.server.url.clone();
    let gateway = Harness::start_custom(VAULT, kernels, move |_, home| {
        broker_toml(home, &url);
        String::new()
    })
    .await;
    (gateway, bao)
}

/// The `Authorization` header the mock server saw on the last `tools/call`.
fn last_authorization(gateway: &Harness) -> String {
    gateway
        .upstream
        .calls("tools/call")
        .pop()
        .and_then(|request| request.headers.get("authorization").cloned())
        .map(|value| value.to_str().unwrap().to_owned())
        .unwrap_or_default()
}

/// Whether the mock OpenBao token `bearer` (`Bearer s.…`) has been revoked.
fn revoked(bao: &MockBao, bearer: &str) -> bool {
    let token = bearer.trim_start_matches("Bearer ");
    bao.state
        .lock()
        .unwrap()
        .tokens
        .values()
        .any(|held| held.token == token && held.revoked)
}

/// Waits, up to five seconds, for `done`.
async fn eventually(what: &str, done: impl Fn() -> bool) {
    for _ in 0..100 {
        if done() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting until {what}");
}

/// The receipts the broker wrote for the gateway. One being written has another name until it is
/// whole.
fn receipts(home: &Path) -> Vec<Bundle> {
    std::fs::read_dir(home.join("broker/receipts"))
        .map(|entries| {
            entries
                .filter_map(Result::ok)
                .filter(|entry| {
                    let name = entry.file_name().to_string_lossy().into_owned();
                    name.starts_with("gateway_") && name.ends_with(".json")
                })
                .map(|entry| serde_json::from_slice(&std::fs::read(entry.path()).unwrap()).unwrap())
                .collect()
        })
        .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread")]
async fn each_caller_gets_its_own_credential_and_loses_it_when_exposed() {
    let (gateway, bao) = start(&[]).await;
    // The first call issues the mailer a credential, which the server sees; the caller never does.
    let first = gateway.tool("vault", MAILER, "read_note", json!({})).await;
    assert!(!first.is_tool_error(), "{:?}", first.body);
    assert!(!first.text.contains("s."), "{}", first.text);
    let mailers = last_authorization(&gateway);
    assert!(mailers.starts_with("Bearer s."), "{mailers}");
    assert_eq!(bao.live_tokens(), 1);
    // The next call presents the same one.
    gateway.tool("vault", MAILER, "read_note", json!({})).await;
    assert_eq!(last_authorization(&gateway), mailers);
    assert_eq!(bao.live_tokens(), 1);
    // Another caller gets its own.
    gateway.tool("vault", OTHER, "read_note", json!({})).await;
    let others = last_authorization(&gateway);
    assert!(others.starts_with("Bearer s.") && others != mailers);
    assert_eq!(bao.live_tokens(), 2);

    // The mailer reads an untrusted page: the fence revokes its credential at once, and the
    // broker proves it dead.
    gateway.tool("web", MAILER, "fetch_page", json!({})).await;
    eventually("the mailer's credential is revoked", || {
        revoked(&bao, &mailers)
    })
    .await;
    eventually("a receipt is written", || {
        !receipts(gateway.home.path()).is_empty()
    })
    .await;
    // An exposed caller gets no new one, so it loses the server.
    let refused = gateway.tool("vault", MAILER, "read_note", json!({})).await;
    assert!(refused.is_tool_error(), "{:?}", refused.body);
    assert!(
        refused.tool_text().contains("could not give") && refused.tool_text().contains("exposed"),
        "{}",
        refused.tool_text()
    );
    assert_eq!(bao.live_tokens(), 1);
    // The other caller keeps its own.
    let kept = gateway.tool("vault", OTHER, "read_note", json!({})).await;
    assert!(!kept.is_tool_error(), "{:?}", kept.body);
    assert_eq!(last_authorization(&gateway), others);

    // Operators see each grant.
    let status = gateway.get("/sanitaire/v1/status", Some(OPERATOR)).await;
    let grants: BTreeMap<String, String> = status.body["credentials"]
        .as_array()
        .unwrap()
        .iter()
        .map(|grant| {
            (
                grant["holder"].as_str().unwrap().to_owned(),
                grant["status"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    assert_eq!(grants[MAILER], "revoked (verified)", "{grants:?}");
    assert_eq!(grants[OTHER], "live", "{grants:?}");

    // The receipt verifies offline against the guard's checkpoint key, which signs the gateway's
    // log too.
    let (key, _) =
        sanitaire_guard::ops::checkpoint_key(&credentials::env(gateway.home.path())).unwrap();
    let bundle = receipts(gateway.home.path()).pop().unwrap();
    assert_eq!(bundle.session, "gateway:default");
    let verification = verify(&bundle, Some(&key));
    assert!(
        verification.problems.is_empty(),
        "{:?}",
        verification.problems
    );
    assert!(verification.unverified.is_empty());
    assert!(verification.fenced.contains(&MAILER.to_owned()));
    let revoked_nodes: Vec<&str> = verification
        .revocations
        .iter()
        .filter(|revoked| revoked.verified_by.is_some())
        .map(|revoked| revoked.credential.as_str())
        .collect();
    assert_eq!(revoked_nodes.len(), 1, "{revoked_nodes:?}");
}

/// The gate then refuses the credential, and one try to revoke it is not enough.
#[tokio::test(flavor = "multi_thread")]
async fn a_credential_refused_after_it_was_minted_is_revoked_until_a_probe_shows_it_dead() {
    let (gateway, bao) = start(&[]).await;
    let (minting, is_minting) = tokio::sync::oneshot::channel();
    let (exposed, is_exposed) = std::sync::mpsc::channel();
    *bao.at_mint.lock().unwrap() = Some(Box::new(move || {
        minting.send(()).unwrap();
        is_exposed.recv().unwrap();
    }));
    bao.state.lock().unwrap().fail_revokes = 1;
    let (refused, ()) = tokio::join!(
        gateway.tool("vault", MAILER, "read_note", json!({})),
        async {
            is_minting.await.unwrap();
            gateway.tool("web", MAILER, "fetch_page", json!({})).await;
            exposed.send(()).unwrap();
        }
    );
    assert!(refused.is_tool_error(), "{:?}", refused.body);
    let text = refused.tool_text();
    assert!(text.contains("not proven revoked yet"), "{text}");
    assert_eq!(bao.live_tokens(), 1);

    // The gateway looks every 15 s for what is due. Should one look only revoke it, a later one
    // sees it dead.
    let started = Instant::now();
    loop {
        let answer = gateway.get("/sanitaire/v1/status", Some(OPERATOR)).await;
        let status = &answer.body["credentials"][0]["status"];
        if status == "revoked (verified)" {
            break;
        }
        assert!(started.elapsed() < Duration::from_secs(90), "{status}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(bao.live_tokens(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn callers_exposed_at_once_get_a_receipt_each_naming_themselves() {
    let (gateway, bao) = start(&[]).await;
    for caller in [MAILER, OTHER] {
        gateway.tool("vault", caller, "read_note", json!({})).await;
    }
    assert_eq!(bao.live_tokens(), 2);
    tokio::join!(
        gateway.tool("web", MAILER, "fetch_page", json!({})),
        gateway.tool("web", OTHER, "fetch_page", json!({})),
    );
    eventually("both receipts are written", || {
        receipts(gateway.home.path()).len() == 2
    })
    .await;
    let mut named: Vec<String> = receipts(gateway.home.path())
        .into_iter()
        .map(|bundle| {
            let holder = bundle.receipt.patient_zero.clone().unwrap().0;
            let verification = verify(&bundle, Some(&bundle.checkpoint_key));
            assert!(verification.complete(), "{verification:?}");
            let cause = verification.incident.unwrap().cause.unwrap();
            assert_eq!(cause.node, holder);
            holder
        })
        .collect();
    named.sort();
    let mut both = vec![MAILER.to_owned(), OTHER.to_owned()];
    both.sort();
    assert_eq!(named, both);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_low_sensitivity_credential_survives_exposure() {
    let bao = MockBao::start();
    let url = bao.server.url.clone();
    let gateway = Harness::start_custom(
        &VAULT.replace("broker = \"reports\"", "broker = \"reports-low\""),
        &[],
        move |_, home| {
            broker_toml(home, &url);
            String::new()
        },
    )
    .await;
    gateway.tool("vault", MAILER, "read_note", json!({})).await;
    let mailers = last_authorization(&gateway);
    gateway.tool("web", MAILER, "fetch_page", json!({})).await;
    let after = gateway.tool("vault", MAILER, "read_note", json!({})).await;
    assert!(!after.is_tool_error(), "{:?}", after.body);
    assert_eq!(last_authorization(&gateway), mailers);
    assert_eq!(bao.live_tokens(), 1);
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
        (OTHER, NodeKind::Agent),
    ] {
        kernel
            .register_node(NodeId(id.to_owned()), kind, None, None)
            .unwrap();
    }
    kernel
}

fn delegate(kernel: &mut Kernel, actor: &str) -> String {
    kernel
        .mint_delegation(
            &NodeId("spiffe://example.org/user/alice".to_owned()),
            &NodeId(actor.to_owned()),
            vec![
                Grant {
                    action: "request_credential".to_owned(),
                    resource: "credential://broker/reports/*".to_owned(),
                },
                Grant {
                    action: "call_tool".to_owned(),
                    resource: "tool://mcp/web/*".to_owned(),
                },
            ],
            &[],
            3_600_000,
            1,
        )
        .unwrap()
        .0
}

fn encode(text: &str) -> String {
    text.bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (byte as char).to_string()
            }
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

fn exchange_form(token: &str, credential: &str) -> String {
    format!(
        "grant_type={}&subject_token={}&subject_token_type={}&resource={}",
        encode(GRANT_TYPE),
        encode(token),
        encode(DELEGATION_TOKEN_TYPE),
        encode(&format!("credential://broker/{credential}")),
    )
}

struct Answer {
    status: u16,
    headers: reqwest::header::HeaderMap,
    body: Value,
}

async fn exchange(
    gateway: &Harness,
    caller: Option<&str>,
    content_type: &str,
    form: String,
) -> Answer {
    let mut request = gateway
        .client
        .post(format!("{}/oauth2/token", gateway.url))
        .header("content-type", content_type)
        .body(form);
    if let Some(caller) = caller {
        request = request.bearer_auth(gateway.token(caller));
    }
    let response = request.send().await.unwrap();
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body = serde_json::from_str(&response.text().await.unwrap()).unwrap_or(Value::Null);
    Answer {
        status,
        headers,
        body,
    }
}

const FORM: &str = "application/x-www-form-urlencoded";

#[tokio::test(flavor = "multi_thread")]
async fn a_caller_trades_a_delegation_token_for_its_own_credential() {
    let mut issuer = issuer();
    let key = issuer.info().unwrap().token_key;
    let (gateway, bao) = start(&[key]).await;
    let token = delegate(&mut issuer, OTHER);

    // RFC 6749 §5.2: no identity, no exchange.
    let anonymous = exchange(&gateway, None, FORM, exchange_form(&token, "reports")).await;
    assert_eq!(anonymous.status, 401);
    assert_eq!(anonymous.body["error"], "invalid_client");
    assert_eq!(anonymous.headers["www-authenticate"], "Bearer");
    // The token endpoint takes a form.
    let json_body = exchange(
        &gateway,
        Some(OTHER),
        "application/json",
        exchange_form(&token, "reports"),
    )
    .await;
    assert_eq!(json_body.body["error"], "invalid_request");
    // Another caller cannot spend the token.
    let stolen = exchange(
        &gateway,
        Some(MAILER),
        FORM,
        exchange_form(&token, "reports"),
    )
    .await;
    assert_eq!(stolen.status, 400);
    assert_eq!(stolen.body["error"], "invalid_request");
    assert!(
        stolen.body["error_description"]
            .as_str()
            .unwrap()
            .contains("current actor"),
        "{:?}",
        stolen.body
    );
    // Only listed credentials are exchanged.
    let unlisted = exchange(
        &gateway,
        Some(OTHER),
        FORM,
        exchange_form(&token, "reports-low"),
    )
    .await;
    assert_eq!(unlisted.body["error"], "invalid_target");
    assert_eq!(bao.live_tokens(), 0);

    // Its own actor gets a credential, as RFC 8693 §2.2.1 has it, that no cache keeps.
    let traded = exchange(
        &gateway,
        Some(OTHER),
        FORM,
        exchange_form(&token, "reports"),
    )
    .await;
    assert_eq!(traded.status, 200, "{:?}", traded.body);
    assert_eq!(traded.headers["cache-control"], "no-store");
    assert_eq!(traded.headers["pragma"], "no-cache");
    assert_eq!(traded.body["issued_token_type"], ACCESS_TOKEN_TYPE);
    assert_eq!(traded.body["token_type"], "Bearer");
    let expires = traded.body["expires_in"].as_u64().unwrap();
    assert!((800..=900).contains(&expires), "{expires}");
    let secret = traded.body["access_token"].as_str().unwrap().to_owned();
    assert!(secret.starts_with("s."));
    assert_eq!(bao.live_tokens(), 1);
    // The grant records on whose behalf it was issued (RFC 8693 `act`).
    let grant = traded.body["sanitaire_grant"].as_str().unwrap();
    let broker = sanitaire_broker::Broker::open(&credentials::env(gateway.home.path()))
        .unwrap()
        .unwrap();
    let stored = broker.store().grant(grant).unwrap().unwrap();
    assert_eq!(stored.session, "gateway:default");
    assert_eq!(stored.holder, OTHER);
    assert_eq!(
        stored.principal.as_deref(),
        Some("spiffe://example.org/user/alice")
    );
    assert!(stored.act.is_some());

    // Once the caller reads untrusted content, the exchanged credential is revoked too, and the
    // caller can trade for no other.
    let read = gateway.tool("web", OTHER, "fetch_page", json!({})).await;
    assert!(!read.is_tool_error(), "{:?}", read.body);
    eventually("the exchanged credential is revoked", || {
        revoked(&bao, &secret)
    })
    .await;
    let again = exchange(
        &gateway,
        Some(OTHER),
        FORM,
        exchange_form(&token, "reports"),
    )
    .await;
    assert_eq!(again.body["error"], "invalid_request");
    assert!(
        again.body["error_description"]
            .as_str()
            .unwrap()
            .contains("gate refuses"),
        "{:?}",
        again.body
    );
    assert_eq!(bao.live_tokens(), 0);
}

/// Only the gateway can erase them, and it may run for months with nothing to revoke. Seals stand in
/// for a GitHub App's: OpenBao needs none.
#[tokio::test(flavor = "multi_thread")]
async fn a_running_gateway_erases_the_secrets_of_credentials_that_expired_a_day_ago() {
    let (gateway, _bao) = start(&[]).await;
    let home = gateway.home.path().to_path_buf();
    let grants = |holder: &str| {
        std::fs::read_dir(home.join("broker/grants"))
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter_map(|path| {
                let grant = serde_json::from_slice(&std::fs::read(&path).ok()?).ok()?;
                Some((path, grant))
            })
            .find(|(_, grant): &(_, Value)| grant["holder"] == holder)
            .unwrap()
    };
    let now = sanitaire_guard::engine::now_ms();
    for (caller, hours_ago) in [(MAILER, 25), (OTHER, 23)] {
        gateway.tool("vault", caller, "read_note", json!({})).await;
        let (path, mut grant) = grants(caller);
        grant["sealed"] = json!("AAAA");
        grant["expires_ms"] = json!(now - hours_ago * 3_600_000);
        std::fs::write(path, grant.to_string()).unwrap();
    }
    gateway
        .tool("vault", RESEARCHER, "read_note", json!({}))
        .await;
    eventually("the older secret is erased", || {
        grants(MAILER).1.get("sealed").is_none()
    })
    .await;
    assert_eq!(grants(OTHER).1["sealed"], "AAAA", "not a day old yet");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revocation_the_queue_lost_is_carried_out_after_a_restart() {
    let (mut gateway, bao) = start(&[]).await;
    gateway.tool("vault", MAILER, "read_note", json!({})).await;
    let mailers = last_authorization(&gateway);
    assert_eq!(bao.live_tokens(), 1);
    gateway.running.take().unwrap().stop().await;

    // Offline, the mailer is exposed, and the queue is lost, as if the gateway had stopped
    // between writing the log and the queue.
    let home = gateway.home.path().to_path_buf();
    let config = Config::parse(&gateway.config).unwrap();
    let store = Store::new(&home);
    let dir = store.gateway_dir(&config.gateway.name);
    {
        let gate = Gate::open(
            &config.gateway.name,
            dir.clone(),
            kernel_config(&config, &store.key_seed().unwrap()).unwrap(),
            Catalog::new(&config),
            false,
        )
        .unwrap();
        gate.flow(
            (
                &NodeId("tool://mcp/web/fetch_page".to_owned()),
                NodeKind::Tool,
            ),
            (&NodeId(MAILER.to_owned()), NodeKind::Agent),
            EdgeKind::Reads,
            Source {
                integrity: Integrity::Untrusted,
                confidentiality: Confidentiality::Internal,
            },
        )
        .unwrap();
        assert_eq!(gate.queued_revocations().unwrap().len(), 1);
    }
    std::fs::remove_file(dir.join("revocations.jsonl")).unwrap();
    assert!(!revoked(&bao, &mailers));

    // Started again, the gateway finds the request in its log and has the broker carry it out.
    gateway.restart().await;
    eventually("the lost revocation is carried out", || {
        revoked(&bao, &mailers)
    })
    .await;
    eventually("a receipt is written", || !receipts(&home).is_empty()).await;
}

#[test]
fn a_configuration_must_name_credentials_the_broker_has() {
    let home = tempfile::tempdir().unwrap();
    let config = |credential: &str| {
        Config::parse(&format!(
            r#"
[gateway]
id = "spiffe://example.org/sanitaire/gateway"
listen = "127.0.0.1:0"
[servers.vault]
url = "http://127.0.0.1:9"
[servers.vault.credential]
broker = "{credential}"
"#
        ))
        .unwrap()
    };
    // Without a broker.toml, nothing can issue the credential.
    let error = credentials::open_broker(&config("reports"), home.path()).unwrap_err();
    assert!(error.contains("has no broker.toml"), "{error}");
    broker_toml(home.path(), "http://127.0.0.1:9");
    assert!(
        credentials::open_broker(&config("reports"), home.path())
            .unwrap()
            .is_some()
    );
    let error = credentials::open_broker(&config("missing"), home.path()).unwrap_err();
    assert!(error.contains("does not define"), "{error}");
    // A credential has exactly one source.
    let both = Config::parse(
        r#"
[gateway]
id = "spiffe://example.org/sanitaire/gateway"
listen = "127.0.0.1:0"
[servers.vault]
url = "http://127.0.0.1:9"
[servers.vault.credential]
broker = "reports"
env = "VAULT_TOKEN"
"#,
    )
    .unwrap_err();
    assert!(
        both.contains("exactly one of env, file and broker"),
        "{both}"
    );
}
