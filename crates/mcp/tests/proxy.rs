//! The relay against a fake MCP server: messages in both directions, calls a policy refuses, and
//! restarts the client never notices.

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod common;

use std::collections::VecDeque;

use common::{Client, FakeSpawner, Scripted, is_error, text};
use sanitaire_mcp::proxy::Verdict;
use serde_json::json;

fn env(token: &str) -> Vec<(String, String)> {
    vec![("GITHUB_TOKEN".to_owned(), token.to_owned())]
}

#[test]
fn requests_answers_and_server_messages_pass_through() {
    let spawner = FakeSpawner::default();
    let record = spawner.record.clone();
    let mut client = Client::start(
        Scripted {
            first: env("ghs_one"),
            verdicts: VecDeque::new(),
        },
        spawner,
    );
    let seen = client.handshake();
    assert_eq!(
        seen.len(),
        2,
        "a log notification, then the answer: {seen:?}"
    );
    assert_eq!(seen[0]["method"], "notifications/message");
    assert_eq!(seen[1]["result"]["serverInfo"]["name"], "fake");
    let listed = client.request("tools/list", json!({}));
    assert_eq!(
        client.until(listed).pop().unwrap()["result"]["tools"][0]["name"],
        "whoami"
    );
    let response = client.call("whoami");
    assert_eq!(text(&response), "generation=1 token=ghs_one leaked=none");
    // Unknown methods and responses the client sends are relayed too.
    let unknown = client.request("resources/list", json!({}));
    assert_eq!(
        client.until(unknown).pop().unwrap()["error"]["code"],
        -32601
    );
    assert_eq!(client.close(), 0);
    assert_eq!(record.lock().unwrap().initializations, 1);
}

#[test]
fn a_refused_call_never_reaches_the_server() {
    let spawner = FakeSpawner::default();
    let record = spawner.record.clone();
    let mut client = Client::start(
        Scripted {
            first: env("ghs_one"),
            verdicts: VecDeque::from([Verdict::Refuse("no, and here is why".to_owned())]),
        },
        spawner,
    );
    client.handshake();
    let refused = client.call("whoami");
    assert!(is_error(&refused));
    assert_eq!(text(&refused), "no, and here is why");
    assert!(record.lock().unwrap().calls.is_empty());
    // The next call goes through.
    assert!(!is_error(&client.call("whoami")));
    client.close();
}

#[test]
fn a_restart_replays_the_handshake_so_the_client_sees_one_server() {
    let spawner = FakeSpawner::default();
    let record = spawner.record.clone();
    let mut client = Client::start(
        Scripted {
            first: env("ghs_one"),
            verdicts: VecDeque::from([Verdict::Forward, Verdict::Restart(env("ghs_two"))]),
        },
        spawner,
    );
    client.handshake();
    assert_eq!(
        text(&client.call("whoami")),
        "generation=1 token=ghs_one leaked=none"
    );
    let seen = {
        let id = client.request("tools/call", json!({ "name": "whoami", "arguments": {} }));
        client.until(id)
    };
    // The new server's start-up log is relayed; its handshake answer is not.
    assert!(
        seen.iter()
            .all(|message| message["result"]["serverInfo"].is_null()),
        "{seen:?}"
    );
    assert_eq!(
        text(seen.last().unwrap()),
        "generation=2 token=ghs_two leaked=none"
    );
    let record = record.lock().unwrap();
    assert_eq!(record.initializations, 2);
    assert_eq!(record.environments.len(), 2);
    drop(record);
    client.close();
}

#[test]
fn calls_in_flight_at_a_restart_get_an_error_to_retry() {
    let spawner = FakeSpawner::default();
    let mut client = Client::start(
        Scripted {
            first: env("ghs_one"),
            verdicts: VecDeque::from([Verdict::Forward, Verdict::Restart(env("ghs_two"))]),
        },
        spawner,
    );
    client.handshake();
    // The old server never answers this one.
    let hanging = client.request("tools/call", json!({ "name": "hang", "arguments": {} }));
    let restarting = client.request("tools/call", json!({ "name": "whoami", "arguments": {} }));
    let seen = client.until(restarting);
    let abandoned = seen
        .iter()
        .find(|message| message["id"] == json!(hanging))
        .expect("the hanging call was answered");
    assert_eq!(abandoned["error"]["code"], -32603);
    assert!(text(seen.last().unwrap()).contains("generation=2"));
    client.close();
}

#[test]
fn when_the_server_exits_the_relay_leaves_with_its_code() {
    let mut client = Client::start(
        Scripted {
            first: env("ghs_one"),
            verdicts: VecDeque::new(),
        },
        FakeSpawner::default(),
    );
    client.handshake();
    client.request("tools/call", json!({ "name": "exit", "arguments": {} }));
    let code = client.relay.take().unwrap().join().unwrap().unwrap();
    assert_eq!(code, 3);
}
