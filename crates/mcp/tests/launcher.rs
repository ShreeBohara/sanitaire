//! The launcher with a real guard session and the broker's mock GitHub: credentials issued once
//! the session is confirmed, calls refused and credentials revoked once it is fenced, and fresh
//! credentials through a restart once it is clean again.

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod common;
#[path = "../../broker/tests/support/mod.rs"]
mod support;

use std::time::Duration;

use common::{Client, FakeSpawner, is_error, text};
use sanitaire_broker::Broker;
use sanitaire_guard::ops;
use sanitaire_mcp::{Attribution, CredentialArg, Launcher, env};
use serde_json::json;
use support::Fixture;

const SESSION: &str = "3b8e0c2f-6a41-4d97-b5e3-9c1f7a2d4e68";
const NEXT: &str = "9d2a7f14-0b3c-4e85-a6d9-2f8c1b5e7a03";

fn launcher(fixture: &Fixture, claimed: &str) -> Launcher {
    let parent = vec![
        ("PATH".to_owned(), "/usr/bin".to_owned()),
        ("SECRET_FROM_PARENT".to_owned(), "do-not-pass".to_owned()),
    ];
    Launcher::new(
        fixture.env.clone(),
        Broker::open(&fixture.env).unwrap(),
        "github".to_owned(),
        vec![CredentialArg::parse("shop-push=GITHUB_TOKEN").unwrap()],
        env::build(parent, &[]).vars,
        Attribution {
            claimed: Some(claimed.to_owned()),
            parent: Some(std::os::unix::process::parent_id()),
        },
    )
    .confirming_for(Duration::from_millis(500))
}

fn token(response: &serde_json::Value) -> String {
    text(response)
        .split_whitespace()
        .find_map(|word| word.strip_prefix("token="))
        .unwrap_or_default()
        .to_owned()
}

#[test]
fn the_server_gets_a_session_credential_and_nothing_withheld() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let spawner = FakeSpawner::default();
    let record = spawner.record.clone();
    let mut client = Client::start(launcher(&fixture, SESSION), spawner);
    client.handshake();
    let response = client.call("whoami");
    assert!(token(&response).starts_with("ghs_"), "{response}");
    assert!(text(&response).contains("leaked=none"), "{response}");
    assert_eq!(fixture.github.live_tokens(), 1);
    let started = record.lock().unwrap().environments[0].clone();
    assert!(started.iter().all(|(name, _)| name != "SECRET_FROM_PARENT"));
    // When the client goes away, the server's credentials go with it.
    client.close();
    assert_eq!(fixture.github.live_tokens(), 0);
}

#[test]
fn exposure_refuses_calls_and_release_brings_fresh_credentials() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let spawner = FakeSpawner::default();
    let record = spawner.record.clone();
    let mut client = Client::start(launcher(&fixture, SESSION), spawner);
    client.handshake();
    let first = token(&client.call("whoami"));

    fixture.read_web(SESSION);
    assert_eq!(
        fixture.github.live_tokens(),
        0,
        "the hook's fence revoked it"
    );
    let refused = client.call("whoami");
    assert!(is_error(&refused), "{refused}");
    assert!(
        text(&refused).contains("has read untrusted content"),
        "{refused}"
    );
    assert!(text(&refused).contains("revoked"), "{refused}");
    assert_eq!(
        record.lock().unwrap().calls.len(),
        1,
        "the refused call never reached the server"
    );

    ops::release(&fixture.env, SESSION).unwrap();
    let response = client.call("whoami");
    assert!(!is_error(&response), "{response}");
    let second = token(&response);
    assert!(second.starts_with("ghs_") && second != first);
    assert!(text(&response).contains("generation=2"));
    assert_eq!(record.lock().unwrap().initializations, 2);
    assert_eq!(fixture.github.live_tokens(), 1);
    client.close();
}

#[test]
fn a_new_session_after_clear_gets_its_own_credentials() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let mut client = Client::start(launcher(&fixture, SESSION), FakeSpawner::default());
    client.handshake();
    let first = token(&client.call("whoami"));
    // Claude Code moves on to a new session in the same process.
    fixture.start(NEXT);
    let response = client.call("whoami");
    let second = token(&response);
    assert!(second.starts_with("ghs_") && second != first, "{response}");
    let broker = Broker::open(&fixture.env).unwrap().unwrap();
    let grants = broker.store().grants();
    let old = grants
        .iter()
        .find(|grant| grant.session == SESSION)
        .unwrap();
    let new = grants.iter().find(|grant| grant.session == NEXT).unwrap();
    assert!(
        old.verified(),
        "the old session's credential was revoked with proof"
    );
    assert!(new.revocation.is_none());
    assert_eq!(fixture.github.live_tokens(), 1);
    client.close();
}

#[test]
fn an_exposed_subagent_stops_the_server_while_the_main_agent_is_clean() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let mut client = Client::start(launcher(&fixture, SESSION), FakeSpawner::default());
    client.handshake();
    client.call("whoami");
    let agent = json!({ "agent_id": "a7c3", "agent_type": "Explore" });
    fixture.hook(SESSION, "SubagentStart", &agent);
    let mut read = json!({
        "tool_name": "WebFetch",
        "tool_input": { "url": "https://forum.example.net/t/2", "prompt": "summarize" },
        "tool_use_id": "t-sub",
        "agent_id": "a7c3",
        "agent_type": "Explore",
    });
    fixture.hook(SESSION, "PreToolUse", &read);
    read["tool_response"] = json!({ "result": "ok" });
    fixture.hook(SESSION, "PostToolUse", &read);
    assert_eq!(
        fixture.github.live_tokens(),
        1,
        "the main agent holds it, and the main agent is clean"
    );
    let refused = client.call("whoami");
    assert!(is_error(&refused), "{refused}");
    assert!(text(&refused).contains("a subagent"), "{refused}");
    assert_eq!(fixture.github.live_tokens(), 0, "the launcher revoked it");
    client.close();
}

#[test]
fn without_confirmation_the_server_starts_without_credentials() {
    let fixture = Fixture::new();
    // No SessionStart: the guard never recorded which session this process runs.
    let spawner = FakeSpawner::default();
    let record = spawner.record.clone();
    let mut client = Client::start(launcher(&fixture, SESSION), spawner);
    client.handshake();
    let started = record.lock().unwrap().environments[0].clone();
    assert!(started.iter().all(|(name, _)| name != "GITHUB_TOKEN"));
    let refused = client.call("whoami");
    assert!(is_error(&refused));
    assert!(
        text(&refused).contains("runs without its credentials"),
        "{refused}"
    );
    assert_eq!(fixture.github.live_tokens(), 0);
    client.close();
}

#[test]
fn a_claimed_session_the_guard_did_not_record_gets_nothing() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    // A configuration that sets CLAUDE_CODE_SESSION_ID to another session.
    let mut client = Client::start(launcher(&fixture, NEXT), FakeSpawner::default());
    client.handshake();
    assert_eq!(fixture.github.live_tokens(), 0);
    client.close();
}

#[test]
fn an_operator_revocation_is_not_undone() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let mut client = Client::start(launcher(&fixture, SESSION), FakeSpawner::default());
    client.handshake();
    client.call("whoami");
    let broker = Broker::open(&fixture.env).unwrap().unwrap();
    let ids: Vec<String> = broker
        .store()
        .grants()
        .into_iter()
        .map(|grant| grant.id)
        .collect();
    broker.revoke(&ids, Duration::from_secs(3)).unwrap();
    let refused = client.call("whoami");
    assert!(is_error(&refused));
    assert!(text(&refused).contains("by an operator"), "{refused}");
    assert_eq!(fixture.github.live_tokens(), 0);
    client.close();
}

#[test]
fn reading_a_resource_after_exposure_is_refused_too() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let mut client = Client::start(launcher(&fixture, SESSION), FakeSpawner::default());
    client.handshake();
    client.call("whoami");
    fixture.read_web(SESSION);
    let read = client.request(
        "resources/read",
        json!({ "uri": "repo://private/README.md" }),
    );
    let refused = client.until(read).pop().unwrap();
    assert_eq!(refused["error"]["code"], -32001, "{refused}");
    assert!(
        refused["error"]["message"]
            .as_str()
            .unwrap()
            .contains("has read untrusted content"),
        "{refused}"
    );
    client.close();
}

#[test]
fn an_idle_server_loses_its_credentials_once_a_subagent_is_exposed() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let mut client = Client::start(launcher(&fixture, SESSION), FakeSpawner::default());
    client.handshake();
    client.call("whoami");
    assert_eq!(fixture.github.live_tokens(), 1);
    fixture.hook(
        SESSION,
        "SubagentStart",
        &json!({ "agent_id": "b2e9", "agent_type": "Explore" }),
    );
    let mut read = json!({
        "tool_name": "WebFetch",
        "tool_input": { "url": "https://forum.example.net/t/3", "prompt": "summarize" },
        "tool_use_id": "t-idle",
        "agent_id": "b2e9",
        "agent_type": "Explore",
    });
    fixture.hook(SESSION, "PreToolUse", &read);
    read["tool_response"] = json!({ "result": "ok" });
    fixture.hook(SESSION, "PostToolUse", &read);
    // No request reaches the launcher; its idle check revokes the credential anyway.
    let deadline = std::time::Instant::now() + Duration::from_secs(8);
    while fixture.github.live_tokens() > 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(fixture.github.live_tokens(), 0);
    client.close();
}

#[test]
fn an_idle_server_gives_up_the_old_sessions_credentials_after_clear() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let mut client = Client::start(launcher(&fixture, SESSION), FakeSpawner::default());
    client.handshake();
    let first = token(&client.call("whoami"));
    fixture.start(NEXT);
    // Nothing is asked of the server; the old session's credential goes anyway.
    let deadline = std::time::Instant::now() + Duration::from_secs(8);
    while fixture.github.live_tokens() > 0 && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(fixture.github.live_tokens(), 0);
    // The next request brings credentials for the session now running.
    let second = token(&client.call("whoami"));
    assert!(second.starts_with("ghs_") && second != first);
    assert_eq!(fixture.github.live_tokens(), 1);
    client.close();
}
