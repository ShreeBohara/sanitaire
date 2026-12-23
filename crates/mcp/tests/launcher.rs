//! The launcher with a real guard session and the broker's mock GitHub: credentials issued once
//! the session is confirmed, calls refused and credentials revoked once it is fenced, and fresh
//! credentials through a restart once it is clean again.

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod common;
#[path = "../../broker/tests/support/mod.rs"]
mod support;

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use common::{Client, FakeSpawner, is_error, text};
use sanitaire_broker::Broker;
use sanitaire_guard::ops;
use sanitaire_mcp::{
    Attribution, CredentialArg, Launcher, env,
    proxy::{Policy, Verdict},
};
use serde_json::json;
use support::{Fixture, within_three_tries};

const SESSION: &str = "3b8e0c2f-6a41-4d97-b5e3-9c1f7a2d4e68";
const NEXT: &str = "9d2a7f14-0b3c-4e85-a6d9-2f8c1b5e7a03";

fn launcher(fixture: &Fixture, claimed: &str) -> Launcher {
    launcher_with(fixture, claimed, &["shop-push=GITHUB_TOKEN"])
}

fn launcher_with(fixture: &Fixture, claimed: &str, credentials: &[&str]) -> Launcher {
    let parent = vec![
        ("PATH".to_owned(), "/usr/bin".to_owned()),
        ("SECRET_FROM_PARENT".to_owned(), "do-not-pass".to_owned()),
    ];
    Launcher::new(
        fixture.env.clone(),
        Broker::open(&fixture.env).unwrap(),
        "github".to_owned(),
        credentials
            .iter()
            .map(|credential| CredentialArg::parse(credential).unwrap())
            .collect(),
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
    let grants = broker.store().read_grants().0;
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
        .read_grants()
        .0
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

// ----- Renewal ----------------------------------------------------------------------------------

/// Makes every credential one of an hour that expires in `left` milliseconds, as time passing would.
fn expire_in(fixture: &Fixture, left: u64) {
    let dir = fixture.env.state.join("broker/grants");
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let mut grant: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let expires = sanitaire_guard::engine::now_ms() + left;
        grant["expires_ms"] = json!(expires);
        grant["issued_ms"] = json!(expires - 60 * 60_000);
        // In one step: the launcher may be reading it.
        let new = fixture.root.path().join("grant");
        std::fs::write(&new, grant.to_string()).unwrap();
        std::fs::rename(new, path).unwrap();
    }
}

/// How many receipts were written. One being written has another name until it is whole.
fn receipts(fixture: &Fixture) -> usize {
    let whole = |path: std::path::PathBuf| path.extension().is_some_and(|end| end == "json");
    std::fs::read_dir(fixture.env.state.join("broker/receipts")).map_or(0, |entries| {
        entries
            .flatten()
            .filter(|entry| whole(entry.path()))
            .count()
    })
}

#[test]
fn a_credential_about_to_expire_is_replaced_and_the_old_one_revoked() {
    within_three_tries(|| {
        let fixture = Fixture::new();
        fixture.start(SESSION);
        let mut client = Client::start(launcher(&fixture, SESSION), FakeSpawner::default());
        client.handshake();
        let first = token(&client.call("whoami"));
        assert_eq!(token(&client.call("whoami")), first, "an hour is left");

        expire_in(&fixture, 4 * 60_000);
        let second = token(&client.call("whoami"));
        assert!(second.starts_with("ghs_") && second != first, "{second}");
        // The call goes first; the old credential right after it.
        let third = token(&client.call("whoami"));
        assert_eq!(third, second);
        // The launcher gives it a second, and leaves the rest to the hooks.
        if fixture.github.live_tokens() != 1 {
            return Err("the old one was not revoked in a second".to_owned());
        }
        assert_eq!(receipts(&fixture), 0, "housekeeping leaves no receipt");
        client.close();
        assert_eq!(fixture.github.live_tokens(), 0);
        Ok(())
    });
}

/// `sanitaire broker verify` may be at work for minutes. The call right after a renewal waits for
/// the revoking of the old credential, but not for that.
#[test]
fn another_broker_process_holds_a_renewal_up_for_a_second_at_most() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let mut client = Client::start(launcher(&fixture, SESSION), FakeSpawner::default());
    client.handshake();
    client.call("whoami");
    expire_in(&fixture, 4 * 60_000);
    let busy = Broker::open(&fixture.env).unwrap().unwrap();
    let held = busy.store().lock().unwrap();
    let started = Instant::now();
    client.call("whoami");
    client.call("whoami");
    let took = started.elapsed();
    assert!(took < Duration::from_secs(3), "{took:?}");
    drop(held);
    // The request is on record, so the next hook of any session carries it out.
    assert_eq!(fixture.github.live_tokens(), 2);
    fixture.hook(SESSION, "Stop", &json!({ "stop_hook_active": false }));
    assert_eq!(fixture.github.live_tokens(), 1);
    client.close();
}

#[test]
fn a_credential_is_kept_until_it_expires_when_renewal_is_off() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let policy = launcher(&fixture, SESSION).renewing(false);
    let mut client = Client::start(policy, FakeSpawner::default());
    client.handshake();
    let first = token(&client.call("whoami"));
    expire_in(&fixture, 60_000);
    assert_eq!(token(&client.call("whoami")), first);
    expire_in(&fixture, 0);
    let refused = client.call("whoami");
    assert!(is_error(&refused), "{refused}");
    assert!(text(&refused).contains("--no-renew"), "{refused}");
    client.close();
}

#[test]
fn a_renewal_that_fails_leaves_the_old_credential_until_it_expires() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let mut client = Client::start(launcher(&fixture, SESSION), FakeSpawner::default());
    client.handshake();
    let first = token(&client.call("whoami"));
    // GitHub grants more than was asked for, so the broker hands nothing out.
    fixture.github.state.lock().unwrap().grant_extra = true;
    expire_in(&fixture, 4 * 60_000);
    assert_eq!(token(&client.call("whoami")), first, "it still works");
    expire_in(&fixture, 0);
    let refused = client.call("whoami");
    assert!(is_error(&refused), "{refused}");
    assert!(
        text(&refused).contains("have expired and could not be renewed"),
        "{refused}"
    );
    client.close();
}

/// A call that never ends cannot keep the server on an expiring credential.
#[test]
fn a_call_in_flight_is_given_until_just_before_the_expiry() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let spawner = FakeSpawner::default();
    let record = spawner.record.clone();
    let mut client = Client::start(launcher(&fixture, SESSION), spawner);
    client.handshake();
    let first = token(&client.call("whoami"));
    let hanging = client.request("tools/call", json!({ "name": "hang", "arguments": {} }));
    while record.lock().unwrap().calls.len() < 2 {
        std::thread::sleep(Duration::from_millis(5));
    }
    expire_in(&fixture, 4 * 60_000);
    assert_eq!(
        token(&client.call("whoami")),
        first,
        "with minutes left, a busy server is not restarted"
    );
    expire_in(&fixture, 12_000);
    let id = client.request("tools/call", json!({ "name": "whoami", "arguments": {} }));
    let seen = client.until(id);
    assert_ne!(token(seen.last().unwrap()), first);
    assert!(
        seen.iter()
            .any(|message| message["id"] == json!(hanging) && message["error"].is_object()),
        "{seen:?}"
    );
    client.close();
}

#[test]
fn a_server_that_exits_leaves_no_credential_behind() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let mut client = Client::start(launcher(&fixture, SESSION), FakeSpawner::default());
    client.handshake();
    client.call("whoami");
    client.request("tools/call", json!({ "name": "exit", "arguments": {} }));
    client.relay.take().unwrap().join().unwrap().unwrap();
    assert_eq!(fixture.github.live_tokens(), 0);
}

/// Exposes a subagent: the main agent, which holds the credentials, stays clean.
fn expose_subagent(fixture: &Fixture) {
    let agent = json!({ "agent_id": "c4d1", "agent_type": "Explore" });
    fixture.hook(SESSION, "SubagentStart", &agent);
    let mut read = json!({
        "tool_name": "WebFetch",
        "tool_input": { "url": "https://forum.example.net/t/4", "prompt": "summarize" },
        "tool_use_id": "t-renewal",
        "agent_id": "c4d1",
        "agent_type": "Explore",
    });
    fixture.hook(SESSION, "PreToolUse", &read);
    read["tool_response"] = json!({ "result": "ok" });
    fixture.hook(SESSION, "PostToolUse", &read);
}

/// Between a renewal and the restart it leads to, the old server still runs with the old token.
#[test]
fn a_fence_during_a_renewal_revokes_the_replaced_credential_too() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let mut policy = launcher(&fixture, SESSION);
    policy.first_environment();
    expire_in(&fixture, 4 * 60_000);
    assert!(matches!(
        policy.check(&json!({}), false),
        Verdict::Restart(_)
    ));
    assert_eq!(fixture.github.live_tokens(), 2);
    expose_subagent(&fixture);
    policy.tick();
    assert_eq!(fixture.github.live_tokens(), 0);
}

/// The files of the session, without its lock.
fn session_files(fixture: &Fixture) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    std::fs::read_dir(fixture.env.store().session_dir(SESSION))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.is_file() && !path.ends_with("lock"))
        .map(|path| (path.clone(), std::fs::read(path).unwrap()))
        .collect()
}

/// A renewal waits for the session's lock, and a hook that holds it may expose the session.
#[test]
fn a_renewal_that_fails_because_the_session_was_just_fenced_refuses_the_call() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let mut policy = launcher(&fixture, SESSION);
    policy.first_environment();
    expire_in(&fixture, 4 * 60_000);
    let clean = session_files(&fixture);
    expose_subagent(&fixture);
    let exposed = session_files(&fixture);
    for (path, bytes) in clean {
        std::fs::write(path, bytes).unwrap();
    }
    fixture.github.state.lock().unwrap().grant_extra = true;

    let hook = fixture.env.store().lock(SESSION).unwrap();
    let call = std::thread::spawn(move || policy.check(&json!({}), false));
    std::thread::sleep(Duration::from_millis(500));
    for (path, bytes) in exposed {
        std::fs::write(path, bytes).unwrap();
    }
    drop(hook);
    let verdict = call.join().unwrap();
    assert!(
        matches!(&verdict, Verdict::Refuse(why) if why.contains("a subagent")),
        "{verdict:?}"
    );
    assert_eq!(fixture.github.live_tokens(), 0);
}

/// Without its record nothing says when the credential expires, or whether an operator revoked it.
#[test]
fn a_credential_whose_record_is_damaged_or_gone_is_not_used_on() {
    for damage in [Some("{"), Some(""), None] {
        let fixture = Fixture::new();
        fixture.start(SESSION);
        let spawner = FakeSpawner::default();
        let record = spawner.record.clone();
        let mut client = Client::start(launcher(&fixture, SESSION), spawner);
        client.handshake();
        client.call("whoami");
        let broker = Broker::open(&fixture.env).unwrap().unwrap();
        let id = broker.store().read_grants().0[0].id.clone();
        let file = fixture.env.state.join(format!("broker/grants/{id}.json"));
        match damage {
            Some(text) => std::fs::write(&file, text).unwrap(),
            None => std::fs::remove_file(&file).unwrap(),
        }
        let refused = text(&client.call("whoami"));
        assert!(refused.contains(&id), "{damage:?}: {refused}");
        assert!(refused.contains("reconnect the server"), "{refused}");
        assert_eq!(record.lock().unwrap().calls.len(), 1, "{damage:?}");

        // Exposed, the session is not told that a credential is dead which still works.
        fixture.read_web(SESSION);
        assert_eq!(fixture.github.live_tokens(), 1);
        let refused = text(&client.call("whoami"));
        assert!(refused.contains("could not be revoked"), "{refused}");
        assert!(refused.contains(&id), "{refused}");
        assert!(!refused.contains("were revoked"), "{refused}");

        // Clean again, it gets a new one.
        ops::release(&fixture.env, SESSION).unwrap();
        let response = client.call("whoami");
        assert!(token(&response).starts_with("ghs_"), "{response}");
        assert!(text(&response).contains("generation=2"), "{response}");
        client.close();
    }
}

#[test]
fn a_revocation_that_is_not_proven_is_not_called_done() {
    let fixture = Fixture::new();
    fixture.github.state.lock().unwrap().ignore_revoke = true;
    fixture.start(SESSION);
    let mut client = Client::start(launcher(&fixture, SESSION), FakeSpawner::default());
    client.handshake();
    client.call("whoami");
    fixture.read_web(SESSION);
    assert_eq!(fixture.github.live_tokens(), 1);
    let refused = text(&client.call("whoami"));
    assert!(refused.contains("that is not proven"), "{refused}");
    client.close();
}

/// Its old credential is dead by then, but the new one, which the server never got, may work.
#[test]
fn a_new_credential_that_could_not_be_revoked_is_not_called_revoked() {
    let fixture = Arc::new(Fixture::new());
    fixture.start(SESSION);
    let mut client = Client::start(launcher(&fixture, SESSION), FakeSpawner::default());
    client.handshake();
    client.call("whoami");
    expire_in(&fixture, 4 * 60_000);
    let exposed = fixture.clone();
    *fixture.github.at_mint.lock().unwrap() = Some(Box::new(move || {
        exposed.read_web(SESSION);
        exposed.github.state.lock().unwrap().fail_revokes = 1;
    }));
    let refused = text(&client.call("whoami"));
    assert_eq!(fixture.github.live_tokens(), 1);
    assert!(refused.contains("that is not proven"), "{refused}");
    // Any later hook call goes on with it.
    std::thread::sleep(std::time::Duration::from_millis(300));
    fixture.hook(SESSION, "Stop", &json!({ "stop_hook_active": false }));
    assert_eq!(fixture.github.live_tokens(), 0);
    let refused = text(&client.call("whoami"));
    assert!(refused.contains("had been revoked already"), "{refused}");
    client.close();
}

/// Nobody else can: without its record, not even its revocation could be requested.
#[test]
fn a_replaced_credential_whose_record_could_not_be_read_is_revoked_when_the_launcher_leaves() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let mut client = Client::start(launcher(&fixture, SESSION), FakeSpawner::default());
    client.handshake();
    let first = token(&client.call("whoami"));
    expire_in(&fixture, 4 * 60_000);
    let broker = Broker::open(&fixture.env).unwrap().unwrap();
    let id = broker.store().read_grants().0[0].id.clone();
    let file = fixture.env.state.join(format!("broker/grants/{id}.json"));
    let kept = std::fs::read(&file).unwrap();
    let damaged = file.clone();
    *fixture.github.at_mint.lock().unwrap() = Some(Box::new(move || {
        std::fs::write(damaged, "{").unwrap();
    }));
    assert_ne!(token(&client.call("whoami")), first);
    // The next call goes through only after the launcher has tried to revoke the old one.
    client.call("whoami");
    assert_eq!(fixture.github.live_tokens(), 2);
    std::fs::write(&file, kept).unwrap();
    client.close();
    assert_eq!(fixture.github.live_tokens(), 0);
}

// ----- An operator during a renewal -------------------------------------------------------------

/// The grants on record, oldest first.
fn grants(fixture: &Fixture) -> Vec<sanitaire_broker::store::Grant> {
    let broker = Broker::open(&fixture.env).unwrap().unwrap();
    let mut grants = broker.store().read_grants().0;
    grants.sort_by_key(|grant| grant.expires_ms);
    grants
}

fn assert_stopped(verdict: &Verdict) {
    assert!(
        matches!(verdict, Verdict::Refuse(why) if why.contains("by an operator")),
        "{verdict:?}"
    );
}

#[test]
fn an_operator_who_revokes_a_credential_while_it_is_replaced_revokes_both() {
    let fixture = Arc::new(Fixture::new());
    fixture.start(SESSION);
    let spawner = FakeSpawner::default();
    let record = spawner.record.clone();
    let mut client = Client::start(launcher(&fixture, SESSION), spawner);
    client.handshake();
    client.call("whoami");
    expire_in(&fixture, 4 * 60_000);
    let old = grants(&fixture)[0].id.clone();
    let operator = fixture.clone();
    *fixture.github.at_mint.lock().unwrap() = Some(Box::new(move || {
        let broker = Broker::open(&operator.env).unwrap().unwrap();
        broker.revoke(&[old], Duration::from_secs(3)).unwrap();
    }));
    for _ in 0..2 {
        let refused = client.call("whoami");
        assert!(text(&refused).contains("by an operator"), "{refused}");
        assert_eq!(fixture.github.live_tokens(), 0);
    }
    assert_eq!(record.lock().unwrap().calls.len(), 1);
    client.close();
}

/// The request is in the log at once, but in the credential's record only once whoever asked has the
/// broker's lock.
#[test]
fn an_operators_request_counts_from_when_the_log_has_it() {
    for running_on_the_new_one in [false, true] {
        let fixture = Fixture::new();
        fixture.start(SESSION);
        let mut policy = launcher(&fixture, SESSION);
        policy.first_environment();
        expire_in(&fixture, 4 * 60_000);
        let old = grants(&fixture)[0].node.clone();
        assert!(matches!(
            policy.check(&json!({}), false),
            Verdict::Restart(_)
        ));
        if running_on_the_new_one {
            assert_eq!(policy.check(&json!({}), false), Verdict::Forward);
        }
        ops::revoke_credentials(&fixture.env, SESSION, &[old], "sanitaire-broker").unwrap();
        if !running_on_the_new_one {
            assert_stopped(&policy.check(&json!({}), false));
        }
        policy.restarted(None);
        assert_eq!(
            fixture.github.live_tokens(),
            0,
            "{running_on_the_new_one}: the new one is revoked too"
        );
        assert_stopped(&policy.check(&json!({}), false));
    }
}

#[test]
fn a_replaced_credential_an_operator_revokes_later_stops_nothing() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let mut policy = launcher(&fixture, SESSION);
    policy.first_environment();
    expire_in(&fixture, 4 * 60_000);
    let old = grants(&fixture)[0].id.clone();
    assert!(matches!(
        policy.check(&json!({}), false),
        Verdict::Restart(_)
    ));
    assert_eq!(policy.check(&json!({}), false), Verdict::Forward);
    policy.restarted(None);
    let broker = Broker::open(&fixture.env).unwrap().unwrap();
    broker.revoke(&[old], Duration::from_secs(3)).unwrap();
    assert_eq!(policy.check(&json!({}), false), Verdict::Forward);
    assert_eq!(fixture.github.live_tokens(), 1);
}

#[test]
fn a_session_exposed_and_released_between_two_looks_gets_fresh_credentials() {
    for renewing in [false, true] {
        let fixture = Arc::new(Fixture::new());
        fixture.start(SESSION);
        let mut client = Client::start(launcher(&fixture, SESSION), FakeSpawner::default());
        client.handshake();
        let first = token(&client.call("whoami"));
        let session = fixture.clone();
        let passes = move || {
            session.read_web(SESSION);
            ops::release(&session.env, SESSION).unwrap();
        };
        if renewing {
            expire_in(&fixture, 4 * 60_000);
            *fixture.github.at_mint.lock().unwrap() = Some(Box::new(passes));
        } else {
            passes();
        }
        for _ in 0..2 {
            let response = client.call("whoami");
            let fresh = token(&response);
            assert!(fresh.starts_with("ghs_") && fresh != first, "{response}");
        }
        assert_eq!(fixture.github.live_tokens(), 1, "{renewing}");
        client.close();
        assert_eq!(fixture.github.live_tokens(), 0);
    }
}

#[test]
fn a_log_that_cannot_be_read_as_a_renewal_ends_is_asked_again() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let mut policy = launcher(&fixture, SESSION);
    policy.first_environment();
    expire_in(&fixture, 4 * 60_000);
    let old = grants(&fixture)[0].node.clone();
    assert!(matches!(
        policy.check(&json!({}), false),
        Verdict::Restart(_)
    ));
    assert_eq!(policy.check(&json!({}), false), Verdict::Forward);
    ops::revoke_credentials(&fixture.env, SESSION, &[old], "sanitaire-broker").unwrap();
    let kept = session_files(&fixture);
    for (path, _) in &kept {
        std::fs::write(path, "{").unwrap();
    }
    policy.restarted(None);
    for (path, bytes) in kept {
        std::fs::write(path, bytes).unwrap();
    }
    assert_stopped(&policy.check(&json!({}), false));
    assert_eq!(fixture.github.live_tokens(), 0);
}

/// The launcher could not ask for its revocation, so a person did. That says nothing about what the
/// server holds now.
#[test]
fn a_left_over_credential_an_operator_revokes_does_not_stop_the_next_renewal() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let mut policy = launcher(&fixture, SESSION);
    policy.first_environment();
    let first = grants(&fixture)[0].id.clone();
    let record = fixture.env.state.join("broker").join("grants");
    let record = record.join(format!("{first}.json"));
    expire_in(&fixture, 4 * 60_000);
    let verdict = policy.check(&json!({}), false);
    assert!(matches!(verdict, Verdict::Restart(_)), "{verdict:?}");
    let kept = std::fs::read(&record).unwrap();
    std::fs::write(&record, "{").unwrap();
    policy.restarted(None);
    std::fs::write(&record, kept).unwrap();
    let broker = Broker::open(&fixture.env).unwrap().unwrap();
    broker.revoke(&[first], Duration::from_secs(3)).unwrap();
    assert_eq!(policy.check(&json!({}), false), Verdict::Forward);
    expire_in(&fixture, 4 * 60_000);
    let verdict = policy.check(&json!({}), false);
    assert!(matches!(verdict, Verdict::Restart(_)), "{verdict:?}");
}

/// Issuing goes on from the snapshot, so it works although the log cannot be read. The server must
/// get what was issued then: the launcher goes by the new expiry from there on.
#[test]
fn a_log_that_cannot_be_read_right_after_issuing_does_not_keep_the_server_from_its_credential() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    // Pages make the log long enough for a snapshot.
    for index in 0..40 {
        let mut read = json!({
            "tool_name": "WebFetch",
            "tool_input": { "url": format!("https://site{index}.example/"), "prompt": "read" },
            "tool_use_id": format!("w{index}"),
        });
        fixture.hook(SESSION, "PreToolUse", &read);
        read["tool_response"] = json!({ "result": "" });
        fixture.hook(SESSION, "PostToolUse", &read);
    }
    let dir = fixture.env.store().session_dir(SESSION);
    assert!(dir.join("snapshot.json").exists());
    ops::release(&fixture.env, SESSION).unwrap();
    let mut policy = launcher(&fixture, SESSION);
    policy.first_environment();
    expire_in(&fixture, 4 * 60_000);
    let log = dir.join("log.jsonl");
    let kept = std::fs::read_to_string(&log).unwrap();
    let first = kept.find('\n').unwrap();
    // As long as before: the snapshot knows its place in the log.
    std::fs::write(&log, "x".repeat(first) + &kept[first..]).unwrap();
    assert!(ops::log(&fixture.env, SESSION).is_err());
    let verdict = policy.check(&json!({}), false);
    assert!(matches!(verdict, Verdict::Restart(_)), "{verdict:?}");
    policy.restarted(None);
    // Whether an operator revoked it meanwhile is not known, so no call passes before it is.
    let refused = policy.check(&json!({}), false);
    assert!(matches!(refused, Verdict::Refuse(_)), "{refused:?}");
    let damaged = std::fs::read_to_string(&log).unwrap();
    std::fs::write(&log, kept[..first].to_owned() + &damaged[first..]).unwrap();
    assert_eq!(policy.check(&json!({}), false), Verdict::Forward);
}

/// A day after it expired nobody looks for it any more. It was still never proven dead.
#[test]
fn a_refused_credential_that_expired_unproven_is_not_called_revoked() {
    let fixture = Arc::new(Fixture::new());
    fixture.start(SESSION);
    let mut client = Client::start(launcher(&fixture, SESSION), FakeSpawner::default());
    client.handshake();
    client.call("whoami");
    expire_in(&fixture, 4 * 60_000);
    let exposed = fixture.clone();
    *fixture.github.at_mint.lock().unwrap() = Some(Box::new(move || {
        exposed.read_web(SESSION);
        exposed.github.state.lock().unwrap().fail_revokes = 1;
    }));
    client.call("whoami");
    let refused = grants(&fixture)
        .into_iter()
        .find(|grant| grant.failed.is_some())
        .unwrap();
    let path = fixture
        .env
        .state
        .join("broker")
        .join("grants")
        .join(format!("{}.json", refused.id));
    let mut record: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    record["revocation"]["expired_ms"] = json!(sanitaire_guard::engine::now_ms());
    std::fs::write(&path, record.to_string()).unwrap();
    let said = text(&client.call("whoami"));
    assert!(said.contains("that is not proven"), "{said}");
    assert!(!said.contains("had been revoked already"), "{said}");
    client.close();
}

/// The log could not take the request, so only the broker's record says who asked.
#[test]
fn an_operators_revocation_holds_although_the_log_does_not_have_it() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let mut policy = launcher(&fixture, SESSION);
    policy.first_environment();
    let held = grants(&fixture)[0].id.clone();
    let state = fixture.env.store().session_dir(SESSION);
    let state = state.join("session.json");
    let kept = std::fs::read(&state).unwrap();
    std::fs::remove_file(&state).unwrap();
    let broker = Broker::open(&fixture.env).unwrap().unwrap();
    broker.revoke(&[held], Duration::from_secs(3)).unwrap();
    assert_eq!(fixture.github.live_tokens(), 0);
    std::fs::write(&state, kept).unwrap();
    for _ in 0..2 {
        assert_stopped(&policy.check(&json!({}), false));
    }
    assert_eq!(fixture.github.live_tokens(), 0);
}

#[test]
fn a_launcher_that_leaves_revokes_its_credentials_without_the_sessions_record() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let mut policy = launcher(&fixture, SESSION);
    policy.first_environment();
    assert_eq!(fixture.github.live_tokens(), 1);
    let dir = fixture.env.store().session_dir(SESSION);
    std::fs::remove_file(dir.join("session.json")).unwrap();
    policy.finish();
    assert_eq!(fixture.github.live_tokens(), 0);
}

/// Its calls are refused from then on, so nothing uses the other one any more.
#[test]
fn an_operator_who_revokes_one_credential_of_a_server_ends_its_others() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let both = ["shop-push=GITHUB_TOKEN", "reports=BAO_TOKEN"];
    let mut policy = launcher_with(&fixture, SESSION, &both);
    policy.first_environment();
    assert_eq!(fixture.github.live_tokens(), 1);
    assert_eq!(fixture.bao.live_tokens(), 1);
    let one = grants(&fixture)
        .into_iter()
        .find(|grant| grant.credential == "reports");
    let broker = Broker::open(&fixture.env).unwrap().unwrap();
    let asked = [one.unwrap().id];
    broker.revoke(&asked, Duration::from_secs(3)).unwrap();
    assert_eq!(fixture.github.live_tokens(), 1);
    assert_stopped(&policy.check(&json!({}), false));
    assert_eq!(fixture.github.live_tokens(), 0);
}
