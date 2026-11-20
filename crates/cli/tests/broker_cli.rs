//! `sanitaire broker` and the hook binary together: the hook revokes brokered credentials when a
//! session is exposed, and the receipt verifies from the command line, offline.

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

#[path = "../../broker/tests/support/mod.rs"]
mod support;

use std::{
    io::Write,
    process::{Command, Output, Stdio},
};

use sanitaire_broker::{Broker, IssueRequest};
use serde_json::{Value, json};
use support::Fixture;

const SESSION: &str = "8c2e4a61-0f3b-4d7a-9e5c-1b6d8f2a4c90";

fn command(fixture: &Fixture, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_sanitaire"));
    command
        .args(args)
        .env_remove("CLAUDECODE")
        .env("SANITAIRE_HOME", &fixture.env.state)
        .env("HOME", &fixture.home)
        .env("CLAUDE_PROJECT_DIR", &fixture.project);
    command
}

fn hook(fixture: &Fixture, event: &str, fields: Value) -> Output {
    let mut payload = json!({
        "session_id": SESSION,
        "hook_event_name": event,
        "cwd": fixture.project,
        "transcript_path": format!("{}/.claude/projects/{SESSION}.jsonl", fixture.home),
        "permission_mode": "default",
    });
    payload
        .as_object_mut()
        .unwrap()
        .extend(fields.as_object().unwrap().clone());
    let mut child = command(fixture, &["guard", "hook"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(payload.to_string().as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn the_hook_binary_revokes_and_the_receipt_verifies_from_the_command_line() {
    let fixture = Fixture::new();
    assert!(
        hook(&fixture, "SessionStart", json!({ "source": "startup" }))
            .status
            .success()
    );
    let issued = Broker::open(&fixture.env)
        .unwrap()
        .unwrap()
        .issue(&IssueRequest {
            credential: "shop-push".to_owned(),
            session: SESSION.to_owned(),
            holder: None,
            parent: None,
            delegation: None,
        })
        .unwrap();
    let status = command(&fixture, &["broker", "status"]).output().unwrap();
    assert!(
        text(&status).contains("shop-push  live"),
        "{}",
        text(&status)
    );

    let fetch = json!({
        "tool_name": "WebFetch",
        "tool_input": { "url": "https://forum.example.net/t/9", "prompt": "summarize" },
        "tool_use_id": "t-1",
    });
    assert!(hook(&fixture, "PreToolUse", fetch.clone()).status.success());
    let mut done = fetch;
    done["tool_response"] = json!({ "result": "ok" });
    let post = hook(&fixture, "PostToolUse", done);
    assert!(
        text(&post).contains("revoked 1 credential"),
        "{}",
        text(&post)
    );
    assert_eq!(fixture.github.live_tokens(), 0);

    let status = command(&fixture, &["broker", "status"]).output().unwrap();
    assert!(
        text(&status).contains("revoked (verified)"),
        "{}",
        text(&status)
    );
    let guard_status = command(&fixture, &["guard", "status", SESSION])
        .output()
        .unwrap();
    assert!(
        text(&guard_status).contains("revoked by the broker")
            && !text(&guard_status).contains("rotate: broker"),
        "{}",
        text(&guard_status)
    );

    let receipt = std::fs::read_dir(fixture.env.state.join("broker/receipts"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let key = fixture.checkpoint_key(SESSION);
    let printed = command(&fixture, &["guard", "key"]).output().unwrap();
    assert!(
        text(&printed).starts_with(&format!("{key}\n")),
        "{}",
        text(&printed)
    );
    let verified = command(
        &fixture,
        &[
            "broker",
            "receipt",
            "verify",
            receipt.to_str().unwrap(),
            "--key",
            &key,
        ],
    )
    .output()
    .unwrap();
    assert!(verified.status.success(), "{}", text(&verified));
    assert!(text(&verified).contains("valid and complete"));
    assert!(text(&verified).contains(&issued.grant.node));

    // Offline means offline: verifying needs none of the state directory.
    let elsewhere = tempfile::tempdir().unwrap();
    let copy = elsewhere.path().join("receipt.json");
    std::fs::copy(&receipt, &copy).unwrap();
    let offline = Command::new(env!("CARGO_BIN_EXE_sanitaire"))
        .args([
            "broker",
            "receipt",
            "verify",
            copy.to_str().unwrap(),
            "--key",
            &key,
        ])
        .env("SANITAIRE_HOME", elsewhere.path().join("nothing"))
        .output()
        .unwrap();
    assert!(offline.status.success(), "{}", text(&offline));

    // A receipt edited to hide a live credential fails.
    let mut bundle: Value = serde_json::from_slice(&std::fs::read(&copy).unwrap()).unwrap();
    for entry in bundle["entries"].as_array_mut().unwrap() {
        if entry["event"]["body"]["type"] == "revocation_probed" {
            entry["event"]["body"]["observed"] = json!("200");
        }
    }
    std::fs::write(&copy, bundle.to_string()).unwrap();
    let forged = command(
        &fixture,
        &[
            "broker",
            "receipt",
            "verify",
            copy.to_str().unwrap(),
            "--key",
            &key,
        ],
    )
    .output()
    .unwrap();
    assert_eq!(forged.status.code(), Some(1), "{}", text(&forged));
    assert!(text(&forged).contains("INVALID"));
}

#[test]
fn doctor_checks_each_backend_and_agents_cannot_issue() {
    let fixture = Fixture::new();
    let doctor = command(&fixture, &["broker", "doctor"]).output().unwrap();
    let output = text(&doctor);
    assert!(doctor.status.success(), "{output}");
    assert!(output.contains("ok    bao: broker token works"), "{output}");
    assert!(
        output.contains("ok    github: App 123456 can act for installation 7 (acme)"),
        "{output}"
    );
    assert!(output.contains("ok    dev: development only"), "{output}");

    let issue = command(
        &fixture,
        &["broker", "issue", "shop-push", "--session", SESSION],
    )
    .env("CLAUDECODE", "1")
    .output()
    .unwrap();
    assert_eq!(issue.status.code(), Some(1));
    assert!(
        text(&issue).contains("must be done by a person"),
        "{}",
        text(&issue)
    );
    assert_eq!(fixture.github.live_tokens(), 0);
}
