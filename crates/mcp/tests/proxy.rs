//! The relay against a fake MCP server: messages in both directions, calls a policy refuses, and
//! restarts the client never notices.

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

mod common;

use std::{
    collections::VecDeque,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

use common::{Client, FakeSpawner, Scripted, is_error, text};
use sanitaire_mcp::proxy::{Handle, Policy, Spawner, Started, Verdict};
use serde_json::json;

fn env(token: &str) -> Vec<(String, String)> {
    vec![("GITHUB_TOKEN".to_owned(), token.to_owned())]
}

#[test]
fn requests_answers_and_server_messages_pass_through() {
    let spawner = FakeSpawner::default();
    let record = spawner.record.clone();
    let mut client = Client::start(Scripted::new(env("ghs_one"), VecDeque::new()), spawner);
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
        Scripted::new(
            env("ghs_one"),
            VecDeque::from([Verdict::Refuse("no, and here is why".to_owned())]),
        ),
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
        Scripted::new(
            env("ghs_one"),
            VecDeque::from([Verdict::Forward, Verdict::Restart(env("ghs_two"))]),
        ),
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
fn calls_in_flight_at_a_restart_are_told_they_may_have_completed() {
    let spawner = FakeSpawner::default();
    let mut client = Client::start(
        Scripted::new(
            env("ghs_one"),
            VecDeque::from([Verdict::Forward, Verdict::Restart(env("ghs_two"))]),
        ),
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
    let told = abandoned["error"]["message"].as_str().unwrap();
    assert!(
        told.contains("may or may not have completed") && told.contains("check before repeating"),
        "a call that may have had its effect is not to be repeated blindly: {told}"
    );
    assert!(text(seen.last().unwrap()).contains("generation=2"));
    client.close();
}

#[test]
fn a_waiting_call_goes_on_once_the_calls_before_it_are_answered() {
    let mut client = Client::start(
        Scripted::new(
            env("ghs_one"),
            VecDeque::from([Verdict::Forward, Verdict::Wait(Duration::from_secs(60))]),
        ),
        FakeSpawner::default(),
    );
    client.handshake();
    let slow = client.request("tools/call", json!({ "name": "slow", "arguments": {} }));
    let waiting = client.request("tools/call", json!({ "name": "whoami", "arguments": {} }));
    let started = Instant::now();
    let seen = client.until(waiting);
    assert!(started.elapsed() < Duration::from_secs(30));
    assert_eq!(seen[0]["id"], json!(slow));
    client.close();
}

#[test]
fn a_wait_ends_and_the_policy_still_hears_the_time_during_it() {
    let policy = Scripted::new(
        env("ghs_one"),
        VecDeque::from([Verdict::Forward, Verdict::Wait(Duration::from_millis(4500))]),
    );
    let ticks = policy.ticks_by_question.clone();
    let mut client = Client::start(policy, FakeSpawner::default());
    client.handshake();
    client.request("tools/call", json!({ "name": "hang", "arguments": {} }));
    assert!(!is_error(&client.call("whoami")));
    // Between the question that made it wait and the next one. A tick is due every two seconds.
    let ticks = ticks.lock().unwrap().clone();
    assert_eq!(ticks.len(), 3, "{ticks:?}");
    assert!(ticks[2] > ticks[1], "{ticks:?}");
    client.close();
}

#[test]
fn a_restarted_server_that_describes_itself_differently_is_reported() {
    for (version, expected) in [
        (
            None,
            Some("its version was \"1\" and is now \"2\"".to_owned()),
        ),
        (Some("1.4.0".to_owned()), None),
    ] {
        let policy = Scripted::new(
            env("ghs_one"),
            VecDeque::from([Verdict::Restart(env("ghs_two"))]),
        );
        let restarts = policy.restarts.clone();
        let spawner = FakeSpawner {
            version,
            ..FakeSpawner::default()
        };
        let mut client = Client::start(policy, spawner);
        client.handshake();
        client.call("whoami");
        client.close();
        assert_eq!(*restarts.lock().unwrap(), [expected]);
    }
}

/// What the server held is revoked in `finish`, so every way out has to pass through it.
#[test]
fn the_policy_hears_of_the_end_however_it_comes() {
    // The server exits.
    let policy = Scripted::new(env("ghs_one"), VecDeque::new());
    let finished = policy.finished.clone();
    let mut client = Client::start(policy, FakeSpawner::default());
    client.handshake();
    client.request("tools/call", json!({ "name": "exit", "arguments": {} }));
    assert_eq!(
        client.relay.take().unwrap().join().unwrap().unwrap(),
        3,
        "with the server's code"
    );
    assert_eq!(finished.load(Ordering::SeqCst), 1);

    // It cannot be restarted.
    let policy = Scripted::new(
        env("ghs_one"),
        VecDeque::from([Verdict::Restart(env("ghs_two"))]),
    );
    let finished = policy.finished.clone();
    let spawner = FakeSpawner {
        limit: Some(1),
        ..FakeSpawner::default()
    };
    let mut client = Client::start(policy, spawner);
    client.handshake();
    client.request("tools/call", json!({ "name": "whoami", "arguments": {} }));
    assert!(client.relay.take().unwrap().join().unwrap().is_err());
    assert_eq!(finished.load(Ordering::SeqCst), 1);
}

#[test]
fn when_the_server_exits_the_relay_leaves_with_its_code() {
    let mut client = Client::start(
        Scripted::new(env("ghs_one"), VecDeque::new()),
        FakeSpawner::default(),
    );
    client.handshake();
    client.request("tools/call", json!({ "name": "exit", "arguments": {} }));
    let code = client.relay.take().unwrap().join().unwrap().unwrap();
    assert_eq!(code, 3);
}

#[test]
fn every_message_but_the_plumbing_goes_through_the_gate() {
    let spawner = FakeSpawner::default();
    let record = spawner.record.clone();
    let mut client = Client::start(
        Scripted::new(
            env("ghs_one"),
            VecDeque::from([
                Verdict::Refuse("no resources".to_owned()),
                Verdict::Refuse("no notifications".to_owned()),
                Verdict::Refuse("no tools".to_owned()),
            ]),
        ),
        spawner,
    );
    // The handshake and the tool list are plumbing: no verdict is spent on them.
    client.handshake();
    let listed = client.request("tools/list", json!({}));
    assert!(client.until(listed).pop().unwrap()["result"]["tools"].is_array());
    // A resource read can use a credential as surely as a tool call.
    let read = client.request(
        "resources/read",
        json!({ "uri": "repo://private/README.md" }),
    );
    let refused = client.until(read).pop().unwrap();
    assert_eq!(refused["error"]["code"], -32001);
    assert_eq!(refused["error"]["message"], "no resources");
    // A tool call sent as a notification is gated too; it simply does not arrive.
    client.send(&json!({ "jsonrpc": "2.0", "method": "tools/call", "params": { "name": "whoami", "arguments": {} } }));
    let refused = client.call("whoami");
    assert!(is_error(&refused));
    assert_eq!(text(&refused), "no tools");
    assert!(record.lock().unwrap().calls.is_empty());
    client.close();
}

#[test]
fn batches_and_junk_never_reach_the_server() {
    let spawner = FakeSpawner::default();
    let record = spawner.record.clone();
    let mut client = Client::start(Scripted::new(env("ghs_one"), VecDeque::new()), spawner);
    client.handshake();
    client
        .send_raw(r#"[{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"whoami"}}]"#);
    let batch = client.recv();
    assert_eq!(batch["error"]["code"], -32600);
    assert!(batch["id"].is_null());
    client.send_raw("tools/call whoami");
    assert_eq!(client.recv()["error"]["code"], -32700);
    client.send_raw(r#"{"jsonrpc":"2.0","id":8}"#);
    assert_eq!(client.recv()["error"]["code"], -32600);
    assert!(record.lock().unwrap().calls.is_empty());
    client.close();
}

#[test]
fn a_busy_relay_still_tells_the_policy_the_time() {
    let policy = Scripted::new(env("ghs_one"), VecDeque::new());
    let ticks = policy.ticks.clone();
    let mut client = Client::start(policy, FakeSpawner::default());
    client.handshake();
    // A ping every 300 ms never lets two quiet seconds pass.
    let started = std::time::Instant::now();
    while started.elapsed() < std::time::Duration::from_millis(4_500) {
        let ping = client.request("ping", json!({}));
        client.until(ping);
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
    assert!(
        ticks.load(std::sync::atomic::Ordering::SeqCst) >= 2,
        "ticked {} times",
        ticks.load(std::sync::atomic::Ordering::SeqCst)
    );
    client.close();
}

// ----- Questions the server asks -----------------------------------------------------------------

/// Calls the tool that asks the user; returns the call's id and the question's.
fn ask(client: &mut Client, server: usize) -> (u64, serde_json::Value) {
    let call = client.request("tools/call", json!({ "name": "ask", "arguments": {} }));
    loop {
        let message = client.recv();
        if message["method"] == "elicitation/create" {
            let text = format!("question of server {server}");
            assert_eq!(message["params"]["message"], text);
            return (call, message["id"].clone());
        }
    }
}

fn answer(client: &mut Client, question: &serde_json::Value, action: &str) {
    client.send(&json!({ "jsonrpc": "2.0", "id": question, "result": { "action": action } }));
}

#[test]
fn an_answer_reaches_the_server_that_asked_while_a_call_waits() {
    let spawner = FakeSpawner::default();
    let record = spawner.record.clone();
    let wait = Verdict::Wait(Duration::from_secs(20));
    let verdicts = VecDeque::from([Verdict::Forward, wait, Verdict::Restart(env("ghs_two"))]);
    let mut client = Client::start(Scripted::new(env("ghs_one"), verdicts), spawner);
    client.handshake();
    let (asking, question) = ask(&mut client, 1);
    let started = Instant::now();
    let waiting = client.request("tools/call", json!({ "name": "whoami", "arguments": {} }));
    std::thread::sleep(Duration::from_millis(200));
    answer(&mut client, &question, "accept");
    let seen = client.until(waiting);
    assert!(started.elapsed() < Duration::from_secs(5), "{seen:?}");
    let done = seen.iter().find(|message| message["id"] == json!(asking));
    assert!(done.unwrap()["result"].is_object(), "{seen:?}");
    assert!(text(seen.last().unwrap()).starts_with("generation=2"));
    let accepted = json!({ "action": "accept" });
    assert_eq!(record.lock().unwrap().answers, [(1, accepted)]);
    client.close();
}

#[test]
fn an_answer_meant_for_the_old_server_never_reaches_the_new_one() {
    let spawner = FakeSpawner::default();
    let record = spawner.record.clone();
    let verdicts = VecDeque::from([Verdict::Forward, Verdict::Restart(env("ghs_two"))]);
    let mut client = Client::start(Scripted::new(env("ghs_one"), verdicts), spawner);
    client.handshake();
    let (_, old) = ask(&mut client, 1);
    // The restart waits for the call that asks, then cuts it off, and takes its question back.
    let restarting = client.request("tools/call", json!({ "name": "whoami", "arguments": {} }));
    let seen = client.until(restarting);
    let taken_back = seen
        .iter()
        .find(|m| m["method"] == "notifications/cancelled");
    assert_eq!(taken_back.unwrap()["params"]["requestId"], old, "{seen:?}");
    let (call, new) = ask(&mut client, 2);
    answer(&mut client, &old, "accept");
    answer(&mut client, &new, "decline");
    client.until(call);
    let declined = json!({ "action": "decline" });
    assert_eq!(record.lock().unwrap().answers, [(2, declined)]);
    client.close();
}

#[test]
fn a_cancellation_reaches_only_the_server_that_has_the_request() {
    let spawner = FakeSpawner::default();
    let record = spawner.record.clone();
    let wait = Verdict::Wait(Duration::from_secs(20));
    let verdicts = VecDeque::from([Verdict::Forward, wait, Verdict::Restart(env("ghs_two"))]);
    let mut client = Client::start(Scripted::new(env("ghs_one"), verdicts), spawner);
    client.handshake();
    let hanging = client.request("tools/call", json!({ "name": "hang", "arguments": {} }));
    let started = Instant::now();
    let waiting = client.request("tools/call", json!({ "name": "whoami", "arguments": {} }));
    std::thread::sleep(Duration::from_millis(200));
    let cancel = json!({ "jsonrpc": "2.0", "method": "notifications/cancelled",
        "params": { "requestId": hanging } });
    client.send(&cancel);
    client.until(waiting);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "no answer is due"
    );
    // The new server never had it.
    client.send(&cancel);
    client.call("whoami");
    assert_eq!(record.lock().unwrap().cancelled, [(1, json!(hanging))]);
    client.close();
}

fn cancel(client: &mut Client, request: u64) {
    client.send(
        &json!({ "jsonrpc": "2.0", "method": "notifications/cancelled",
        "params": { "requestId": request, "reason": "the user pressed Esc" } }),
    );
}

/// Whichever is cancelled, the call the relay is asking the policy about or one behind it.
#[test]
fn a_call_cancelled_while_it_is_held_back_never_runs() {
    let spawner = FakeSpawner::default();
    let record = spawner.record.clone();
    let wait = Verdict::Wait(Duration::from_secs(20));
    let verdicts = VecDeque::from([Verdict::Forward, wait]);
    let mut client = Client::start(Scripted::new(env("ghs_one"), verdicts), spawner);
    client.handshake();
    let (asking, question) = ask(&mut client, 1);
    let first = client.request("tools/call", json!({ "name": "first", "arguments": {} }));
    let second = client.request("tools/call", json!({ "name": "second", "arguments": {} }));
    cancel(&mut client, first);
    cancel(&mut client, second);
    // Only now can the call end that the first one waits for.
    answer(&mut client, &question, "accept");
    let last = client.request("tools/call", json!({ "name": "whoami", "arguments": {} }));
    let seen = client.until(last);
    assert!(
        seen.iter().any(|message| message["id"] == asking),
        "{seen:?}"
    );
    for cancelled in [first, second] {
        assert!(seen.iter().all(|m| m["id"] != cancelled), "{seen:?}");
    }
    let record = record.lock().unwrap();
    assert_eq!(record.calls, ["ask", "whoami"]);
    assert!(record.cancelled.is_empty(), "no server had them");
    drop(record);
    client.close();
}

/// Takes its time over each call, as the launcher does while it renews.
struct Slow(Verdict);

impl Policy for Slow {
    fn first_environment(&mut self) -> Vec<(String, String)> {
        env("ghs_one")
    }

    fn check(&mut self, _message: &serde_json::Value, _busy: bool) -> Verdict {
        std::thread::sleep(Duration::from_millis(500));
        std::mem::replace(&mut self.0, Verdict::Forward)
    }
}

#[test]
fn a_call_cancelled_while_the_policy_is_asked_never_runs() {
    for first in [Verdict::Forward, Verdict::Restart(env("ghs_two"))] {
        let spawner = FakeSpawner::default();
        let record = spawner.record.clone();
        let mut client = Client::start(Slow(first), spawner);
        client.handshake();
        let held = client.request("tools/call", json!({ "name": "held", "arguments": {} }));
        cancel(&mut client, held);
        let last = client.request("tools/call", json!({ "name": "whoami", "arguments": {} }));
        let seen = client.until(last);
        assert!(seen.iter().all(|m| m["id"] != held), "{seen:?}");
        assert_eq!(record.lock().unwrap().calls, ["whoami"]);
        client.close();
    }
}

#[test]
fn what_a_client_sent_before_it_left_is_still_relayed() {
    let spawner = FakeSpawner::default();
    let record = spawner.record.clone();
    let mut client = Client::start(Slow(Verdict::Forward), spawner);
    client.handshake();
    client.request("tools/call", json!({ "name": "one", "arguments": {} }));
    client.request("tools/call", json!({ "name": "two", "arguments": {} }));
    client.close();
    assert_eq!(record.lock().unwrap().calls, ["one", "two"]);
}

/// A server that could make the relay panic would keep its credential: nothing would revoke it.
#[test]
fn malformed_questions_of_a_server_are_dropped_and_the_relay_goes_on() {
    let policy = Scripted::new(env("ghs_one"), VecDeque::new());
    let finished = policy.finished.clone();
    let mut client = Client::start(policy, FakeSpawner::default());
    client.handshake();
    let call = client.request(
        "tools/call",
        json!({ "name": "malformed", "arguments": {} }),
    );
    assert_eq!(client.until(call).len(), 1, "only the answer to the call");
    client.close();
    assert_eq!(finished.load(Ordering::SeqCst), 1);
}

// ----- A server that does not start again --------------------------------------------------------

#[test]
fn a_server_that_does_not_start_again_at_once_gets_a_second_try() {
    let spawner = FakeSpawner::default();
    spawner.broken.store(1, Ordering::SeqCst);
    let verdicts = VecDeque::from([Verdict::Restart(env("ghs_two"))]);
    let mut client = Client::start(Scripted::new(env("ghs_one"), verdicts), spawner);
    client.handshake();
    let response = client.call("whoami");
    assert_eq!(text(&response), "generation=3 token=ghs_two leaked=none");
    client.close();
}

#[test]
fn a_server_that_never_starts_again_ends_the_relay_with_the_reason() {
    let spawner = FakeSpawner::default();
    spawner.broken.store(2, Ordering::SeqCst);
    let record = spawner.record.clone();
    let policy = Scripted::new(
        env("ghs_one"),
        VecDeque::from([Verdict::Restart(env("ghs_two"))]),
    );
    let finished = policy.finished.clone();
    let mut client = Client::start(policy, spawner);
    client.handshake();
    let told = client.call("whoami")["error"]["message"].to_string();
    let error = client.relay.take().unwrap().join().unwrap().unwrap_err();
    for said in [told, error.to_string()] {
        assert!(said.contains("did not start again, tried twice"), "{said}");
    }
    assert_eq!(record.lock().unwrap().environments.len(), 3);
    assert_eq!(
        finished.load(Ordering::SeqCst),
        1,
        "credentials are revoked"
    );
}

/// A server in a shell. It runs `first` when it starts and `last` when its input closes, and answers
/// every request with its token.
#[cfg(unix)]
fn shell_server(first: &str, last: &str) -> sanitaire_mcp::proxy::CommandSpawner {
    let script = format!(
        r#"{first}
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([^,}}]*\).*/\1/p')
  [ -n "$id" ] && printf '{{"jsonrpc":"2.0","id":%s,"result":{{"token":"%s"}}}}\n' "$id" "$GITHUB_TOKEN"
done
{last}
"#
    );
    sanitaire_mcp::proxy::CommandSpawner::new(&["sh", "-c", &script].map(Into::into)).unwrap()
}

/// A policy that restarts the server at the first call.
#[cfg(unix)]
fn restarting() -> Scripted {
    let with_path = |token| {
        let mut env = env(token);
        env.push(("PATH".to_owned(), "/usr/bin:/bin".to_owned()));
        env
    };
    let verdicts = VecDeque::from([Verdict::Restart(with_path("ghs_two"))]);
    Scripted::new(with_path("ghs_one"), verdicts)
}

/// As one does that holds a port or a lock file, and gives it back when its input closes.
#[cfg(unix)]
#[test]
fn a_restart_lets_the_old_server_clean_up_first() {
    let dir = tempfile::tempdir().unwrap();
    let lock = dir.path().join("lock");
    let lock = lock.to_str().unwrap();
    let spawner = shell_server(
        &format!("[ -e '{lock}' ] && exit 1; : > '{lock}'"),
        &format!("sleep 0.5; rm '{lock}'"),
    );
    let mut client = Client::start(restarting(), spawner);
    client.handshake();
    let response = client.call("whoami");
    assert_eq!(response["result"]["token"], "ghs_two", "{response}");
    client.close();
}

/// The policy revokes the credentials of a session exposed meanwhile, so it must hear the time.
#[cfg(unix)]
#[test]
fn the_policy_hears_the_time_during_a_slow_restart() {
    // The old server ends after 2.9 s and the new one answers 1.5 s later: two ticks are due by then,
    // one in each wait.
    let slow_start = r#"[ "$GITHUB_TOKEN" = ghs_two ] && sleep 1.5"#;
    let slow_end = r#"[ "$GITHUB_TOKEN" = ghs_one ] && sleep 2.9"#;
    // A late first one leaves no time for the second, so a busy machine gets three tries.
    let heard = || {
        let policy = restarting();
        let ticks = policy.ticks_by_restart.clone();
        let mut client = Client::start(policy, shell_server(slow_start, slow_end));
        client.handshake();
        assert_eq!(client.call("whoami")["result"]["token"], "ghs_two");
        client.close();
        ticks.load(Ordering::SeqCst) >= 2
    };
    assert!((0..3).any(|_| heard()));
}

#[cfg(unix)]
#[test]
fn a_client_that_leaves_during_a_restart_is_not_waited_for() {
    let policy = restarting();
    let finished = policy.finished.clone();
    let silent = r#"[ "$GITHUB_TOKEN" = ghs_two ] && exec sleep 30"#;
    let mut client = Client::start(policy, shell_server(silent, ""));
    client.handshake();
    client.request("tools/call", json!({ "name": "whoami", "arguments": {} }));
    std::thread::sleep(Duration::from_millis(700));
    let started = Instant::now();
    let _ = client.leave();
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(finished.load(Ordering::SeqCst), 1);
}

// ----- No request is left without an answer -----------------------------------------------------

fn call(client: &mut Client, tool: &str) -> u64 {
    client.request("tools/call", json!({ "name": tool, "arguments": {} }))
}

fn error(client: &Client, request: u64) -> String {
    let answer = client.until(request).pop().unwrap();
    answer["error"]["message"].as_str().unwrap().to_owned()
}

/// Asks about each call for a while, and has the second one wait.
struct Pondering(Duration, VecDeque<Verdict>);

impl Policy for Pondering {
    fn first_environment(&mut self) -> Vec<(String, String)> {
        env("ghs_one")
    }

    fn check(&mut self, _message: &serde_json::Value, _busy: bool) -> Verdict {
        let verdict = self.1.pop_front().unwrap_or(Verdict::Forward);
        if matches!(verdict, Verdict::Wait(_)) {
            std::thread::sleep(self.0);
        }
        verdict
    }
}

#[test]
fn a_held_back_call_does_not_wait_for_a_server_that_died() {
    // It dies while the call waits, or while the policy is asked about it.
    for pondering in [Duration::ZERO, Duration::from_secs(1)] {
        let verdicts = VecDeque::from([
            Verdict::Forward,
            Verdict::Wait(Duration::from_secs(20)),
            Verdict::Restart(env("ghs_two")),
        ]);
        let policy = Pondering(pondering, verdicts);
        let mut client = Client::start(policy, FakeSpawner::default());
        client.handshake();
        let started = Instant::now();
        let open = call(&mut client, "die");
        let held = call(&mut client, "whoami");
        let told = error(&client, open);
        assert!(told.contains("may or may not have completed"), "{told}");
        let answer = client.until(held).pop().unwrap();
        assert!(text(&answer).contains("generation=2"), "{answer}");
        assert!(started.elapsed() < Duration::from_secs(15), "{pondering:?}");
        client.close();
    }
}

#[test]
fn every_call_is_answered_when_the_server_does_not_start_again() {
    let spawner = FakeSpawner::default();
    spawner.broken.store(2, Ordering::SeqCst);
    let verdicts = VecDeque::from([Verdict::Restart(env("ghs_two"))]);
    let mut client = Client::start(Scripted::new(env("ghs_one"), verdicts), spawner);
    client.handshake();
    let calls: Vec<u64> = (0..4).map(|_| call(&mut client, "whoami")).collect();
    cancel(&mut client, calls[2]);
    let told = error(&client, calls[0]);
    assert!(told.contains("did not start again"), "{told}");
    let told = error(&client, calls[1]);
    assert!(told.contains("never saw this request"), "{told}");
    // Nobody waits for the third one any more.
    let last = client.until(calls[3]);
    assert_eq!(last.len(), 1, "{last:?}");
    let _ = client.relay.take().unwrap().join().unwrap().unwrap_err();
}

#[test]
fn calls_are_answered_when_the_server_exits() {
    let mut client = Client::start(
        Scripted::new(env("ghs_one"), VecDeque::new()),
        FakeSpawner::default(),
    );
    client.handshake();
    let hanging = call(&mut client, "hang");
    call(&mut client, "exit");
    let told = error(&client, hanging);
    assert!(told.contains("ended before it answered"), "{told}");
    assert_eq!(client.relay.take().unwrap().join().unwrap().unwrap(), 3);
}

/// Servers that have ended by the time their last words arrive.
struct EndedFirst(FakeSpawner);

struct Ended(Box<dyn Handle>);

impl Handle for Ended {
    fn ended(&mut self) -> bool {
        true
    }

    fn stop(&mut self, grace: Duration) -> Option<i32> {
        self.0.stop(grace)
    }
}

impl Spawner for EndedFirst {
    fn spawn(&mut self, env: &[(String, String)]) -> std::io::Result<Started> {
        let mut started = self.0.spawn(env)?;
        started.handle = Box::new(Ended(started.handle));
        Ok(started)
    }
}

#[test]
fn an_answer_that_arrives_after_the_old_server_has_ended_is_passed_on() {
    let verdicts = VecDeque::from([Verdict::Forward, Verdict::Restart(env("ghs_two"))]);
    let policy = Scripted::new(env("ghs_one"), verdicts);
    let mut client = Client::start(policy, EndedFirst(FakeSpawner::default()));
    client.handshake();
    let last = call(&mut client, "last");
    let next = call(&mut client, "whoami");
    let answer = client.until(last).pop().unwrap();
    assert!(answer.get("result").is_some(), "{answer}");
    assert!(text(&client.until(next).pop().unwrap()).contains("generation=2"));
    client.close();
}

/// Notes in which order the relay stops servers and gives the credentials back, and how often it
/// looks whether one has ended. These never do by themselves.
#[derive(Clone, Default)]
struct Endless {
    servers: FakeSpawner,
    finished: Arc<AtomicUsize>,
    stopped_first: Arc<AtomicUsize>,
    looks: Arc<AtomicUsize>,
}

struct Unending(Box<dyn Handle>, Endless);

impl Handle for Unending {
    fn ended(&mut self) -> bool {
        self.1.looks.fetch_add(1, Ordering::SeqCst);
        false
    }

    fn stop(&mut self, grace: Duration) -> Option<i32> {
        if self.1.finished.load(Ordering::SeqCst) == 0 {
            self.1.stopped_first.fetch_add(1, Ordering::SeqCst);
        }
        self.0.stop(grace)
    }
}

impl Spawner for Endless {
    fn spawn(&mut self, env: &[(String, String)]) -> std::io::Result<Started> {
        let mut started = self.servers.spawn(env)?;
        started.handle = Box::new(Unending(started.handle, self.clone()));
        Ok(started)
    }
}

/// A server that takes its time to end holds nothing up then, and no new one starts.
#[test]
fn a_client_that_leaves_while_the_old_server_ends_has_the_credentials_revoked_first() {
    let verdicts = VecDeque::from([Verdict::Restart(env("ghs_two"))]);
    let mut policy = Scripted::new(env("ghs_one"), verdicts);
    let spawner = Endless::default();
    policy.finished = spawner.finished.clone();
    let mut client = Client::start(policy, spawner.clone());
    client.handshake();
    call(&mut client, "whoami");
    let _ = client.leave();
    assert_eq!(spawner.finished.load(Ordering::SeqCst), 1);
    assert_eq!(spawner.stopped_first.load(Ordering::SeqCst), 0);
    assert_eq!(spawner.servers.record.lock().unwrap().environments.len(), 1);
    let looks = spawner.looks.load(Ordering::SeqCst);
    assert!(looks < 500, "looked {looks} times");
}

/// Servers in JavaScript write both, and the client reads them.
#[test]
fn an_answer_the_relay_cannot_read_whole_still_answers_the_call() {
    for tool in ["half", "deep"] {
        let verdicts = VecDeque::from([Verdict::Forward, Verdict::Restart(env("ghs_two"))]);
        let policy = Scripted::new(env("ghs_one"), verdicts);
        let mut client = Client::start(policy, FakeSpawner::default());
        client.handshake();
        let odd = call(&mut client, tool);
        let answer = client.recv();
        let line = answer.as_str().expect("not one that `Value` takes");
        assert!(line.contains(&format!("\"id\":{odd}")), "{line}");
        // The restart neither waits for that call nor answers it a second time.
        let next = call(&mut client, "whoami");
        let seen = client.until(next);
        assert!(seen.iter().all(|message| message["id"] != odd), "{seen:?}");
        assert!(text(seen.last().unwrap()).contains("generation=2"));
        client.close();
    }
}

/// The client could not answer it, as only the server knows the question by its id.
#[test]
fn a_question_the_relay_cannot_read_whole_gets_an_error() {
    for tool in ["ask-half", "ask-deep"] {
        let spawner = FakeSpawner::default();
        let record = spawner.record.clone();
        let mut client = Client::start(Scripted::new(env("ghs_one"), VecDeque::new()), spawner);
        client.handshake();
        let id = call(&mut client, tool);
        // The call ends, and nothing else reaches the client.
        let answer = client.recv();
        assert_eq!(answer["id"], id, "{answer}");
        assert_eq!(record.lock().unwrap().answers, [(1, json!(null))]);
        client.close();
    }
}

/// Its instructions can hold anything. Neither the restart nor the comparison needs them.
#[test]
fn a_handshake_the_relay_cannot_read_whole_is_still_one() {
    for instructions in ["<half>", "<deep>"] {
        let verdicts = VecDeque::from([Verdict::Restart(env("ghs_two"))]);
        let policy = Scripted::new(env("ghs_one"), verdicts);
        let restarts = policy.restarts.clone();
        let spawner = FakeSpawner {
            instructions: instructions.to_owned(),
            ..FakeSpawner::default()
        };
        let mut client = Client::start(policy, spawner);
        client.request("initialize", json!({ "protocolVersion": "2025-11-25" }));
        while !client.recv().is_string() {}
        client.send(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
        let answer = client.call("whoami");
        assert!(text(&answer).contains("generation=2"), "{answer}");
        client.close();
        let change = "its version was \"1\" and is now \"2\"".to_owned();
        assert_eq!(*restarts.lock().unwrap(), [Some(change)]);
    }
}

/// An error does not describe a server, so there is nothing to compare the next one with.
#[test]
fn a_server_that_first_refused_the_handshake_is_not_reported_as_changed() {
    let verdicts = VecDeque::from([Verdict::Restart(env("ghs_two"))]);
    let policy = Scripted::new(env("ghs_one"), verdicts);
    let restarts = policy.restarts.clone();
    let spawner = FakeSpawner {
        refuses: true,
        ..FakeSpawner::default()
    };
    let mut client = Client::start(policy, spawner);
    client.handshake();
    assert!(text(&client.call("whoami")).contains("generation=2"));
    client.close();
    assert_eq!(*restarts.lock().unwrap(), [None]);
}

/// Odd text in what the comparison goes by does not hide a change, nor make one up.
#[test]
fn a_changed_server_is_reported_whatever_its_handshake_holds() {
    let version = "its version was \"1\" and is now \"2\"";
    let cases = [
        ("<half>", vec![], None, Some(version)),
        ("<deep>", vec![], None, Some(version)),
        ("", vec!["<half>", "<half>"], None, Some(version)),
        ("<half>", vec!["<deep>", "<deep>"], Some("1"), None),
        (
            "",
            vec!["<half>", "<deep>"],
            Some("1"),
            Some("its capabilities was"),
        ),
        (
            "",
            vec!["known", "<half>"],
            Some("1"),
            Some("its capabilities was"),
        ),
    ];
    for (title, abilities, version, expected) in cases {
        let verdicts = VecDeque::from([Verdict::Restart(env("ghs_two"))]);
        let policy = Scripted::new(env("ghs_one"), verdicts);
        let restarts = policy.restarts.clone();
        let spawner = FakeSpawner {
            title: title.to_owned(),
            abilities: abilities.clone(),
            version: version.map(str::to_owned),
            ..FakeSpawner::default()
        };
        let mut client = Client::start(policy, spawner);
        let id = client.request("initialize", json!({ "protocolVersion": "2025-11-25" }));
        // As a text if the client's own parser does not take it.
        while !matches!(client.recv(), answer if answer.is_string() || answer["id"] == id) {}
        client.send(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }));
        let call = client.request("tools/call", json!({ "name": "whoami", "arguments": {} }));
        assert!(text(client.until(call).last().unwrap()).contains("generation=2"));
        client.close();
        let restarts = restarts.lock().unwrap();
        let [change] = restarts.as_slice() else {
            panic!("{restarts:?}");
        };
        match (change, expected) {
            (Some(change), Some(expected)) => assert!(change.starts_with(expected), "{change}"),
            (change, expected) => assert!(change.is_none() && expected.is_none(), "{change:?}"),
        }
    }
}

/// Without its id, the client would wait for the answer until it gives up.
#[test]
fn a_request_the_relay_cannot_read_whole_is_refused_by_its_id() {
    let spawner = FakeSpawner::default();
    let record = spawner.record.clone();
    let mut client = Client::start(Scripted::new(env("ghs_one"), VecDeque::new()), spawner);
    client.handshake();
    let half = r#""\ud83d""#.to_owned();
    for (id, odd) in [("77", half), (r#""a""#, "[".repeat(200) + &"]".repeat(200))] {
        client.send_raw(&format!(
            r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/call","params":{{"name":"whoami","arguments":{{"x":{odd}}}}}}}"#
        ));
        let answer = client.recv();
        assert_eq!(answer["error"]["code"], -32700, "{answer}");
        assert_eq!(answer["id"].to_string(), id, "{answer}");
    }
    let answer = client.call("whoami");
    assert!(text(&answer).contains("generation=1"), "{answer}");
    client.close();
    assert_eq!(
        record.lock().unwrap().calls,
        ["whoami"],
        "it saw none of them"
    );
}
