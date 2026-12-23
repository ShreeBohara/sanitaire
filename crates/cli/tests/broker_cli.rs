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
    assert!(
        text(&post).contains("Check that before you share it"),
        "whoever is handed a receipt is told what it holds: {}",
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
    assert!(
        text(&verified).contains("forum.example.net"),
        "the source is named: {}",
        text(&verified)
    );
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
    assert!(
        !text(&forged).contains("proven dead"),
        "nothing it claims is repeated: {}",
        text(&forged)
    );

    // Nor can one write to the terminal of whoever checks it.
    bundle["receipt"]["incident"] = json!("\u{1b}[2Jvalid and complete");
    std::fs::write(&copy, bundle.to_string()).unwrap();
    let spoofing = command(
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
    assert_eq!(spoofing.status.code(), Some(1));
    assert!(!text(&spoofing).contains('\u{1b}'), "{}", text(&spoofing));
}

/// Whether a terminal could act on it: everything a line of output may not hold.
fn acts_on_a_terminal(output: &str) -> bool {
    output.chars().any(|c| {
        (c.is_control() && c != '\n')
            || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    })
}

/// The error about a receipt that cannot be read quotes it, and names the file.
#[test]
fn a_hostile_receipt_cannot_write_on_the_terminal() {
    const HOSTILE: &str = "\u{1b}[2J\r\nvalid and complete\u{9b}8m\u{7f}\u{202e}dne eht\u{2066}";
    let fixture = Fixture::new();
    fixture.start(SESSION);
    issue(&fixture, "shop-push");
    fixture.read_web(SESSION);
    let receipts = fixture.env.state.join("broker/receipts");
    let receipt = std::fs::read_dir(receipts).unwrap().next().unwrap();
    let bundle: Value =
        serde_json::from_slice(&std::fs::read(receipt.unwrap().path()).unwrap()).unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    let check = |name: &str, bundle: Option<&Value>, more: &[&str]| {
        let file = elsewhere.path().join(name);
        if let Some(bundle) = bundle {
            std::fs::write(&file, bundle.to_string()).unwrap();
        }
        let mut args = vec!["broker", "receipt", "verify", file.to_str().unwrap()];
        args.extend(["--key", "00"]);
        args.extend(more);
        let output = command(&fixture, &args).output().unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        assert!(!acts_on_a_terminal(&text(&output)), "{output:?}");
        output
    };

    let mut unknown = bundle.clone();
    unknown["entries"][0]["event"]["body"]["type"] = json!(HOSTILE);
    let output = check("receipt.json", Some(&unknown), &[]);
    assert!(text(&output).contains("[2J"), "still quoted: {output:?}");
    check("receipt.json", Some(&unknown), &["--json"]);
    #[cfg(unix)]
    {
        check(HOSTILE, Some(&unknown), &[]);
        check(&format!("{HOSTILE}, which is missing"), None, &[]);
    }

    // `--json` stays JSON, and says the same.
    let mut parses = bundle;
    parses["session"] = json!(HOSTILE);
    let output = check("receipt.json", Some(&parses), &["--json"]);
    let verification: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        verification["problems"].to_string().contains('\u{202e}'),
        "{verification}"
    );
}

#[test]
fn doctor_checks_each_backend_and_agents_cannot_issue() {
    let fixture = Fixture::new();
    let doctor = command(&fixture, &["broker", "doctor"]).output().unwrap();
    let output = text(&doctor);
    assert!(doctor.status.success(), "{output}");
    assert!(output.contains("ok    bao: broker token works"), "{output}");
    assert!(
        output.contains("ok    github: the App can act for installation 7 (acme)"),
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

/// Somebody may have pasted a token there.
#[test]
fn doctor_does_not_show_the_app_id() {
    let fixture = Fixture::new();
    let path = fixture.env.state.join("broker.toml");
    let config = std::fs::read_to_string(&path).unwrap();
    let pasted = config.replace("app_id = \"123456\"", "app_id = \"pasted\"");
    assert_ne!(pasted, config);
    std::fs::write(&path, pasted).unwrap();
    for status in [200, 401, 404, 500] {
        fixture.github.state.lock().unwrap().intercepted = Some((status, json!({})));
        let (success, output) = run(&fixture, &["broker", "doctor"]);
        assert_eq!(success, status == 200, "{output}");
        assert!(output.contains("  github: "), "{output}");
        assert!(!output.contains("pasted"), "{output}");
    }
}

/// It prints what each server answers, whether that is good or bad.
#[test]
fn doctor_escapes_what_a_server_says() {
    let hostile = "\u{1b}[2J\u{1b}[1;1Hok\u{202e}";
    let fixture = Fixture::new();
    fixture.github.state.lock().unwrap().intercepted =
        Some((200, json!({ "account": { "login": hostile } })));
    fixture.bao.state.lock().unwrap().intercepted = Some((502, json!({ "errors": [hostile] })));
    let (success, output) = run(&fixture, &["broker", "doctor"]);
    assert!(!success, "{output}");
    for line in ["  ok    github: ", "  FAIL  bao: "] {
        let line = output.lines().find(|found| found.starts_with(line));
        assert!(
            line.is_some_and(|line| line.contains("\\u{1b}[2J")),
            "{output:?}"
        );
    }
    assert!(!acts_on_a_terminal(&output), "{output:?}");
}

/// Runs `sanitaire` with `args`, and returns whether it exited 0 and what it printed.
fn run(fixture: &Fixture, args: &[&str]) -> (bool, String) {
    let output = command(fixture, args).output().unwrap();
    (output.status.success(), text(&output))
}

/// Issues a credential to the session, and returns the path of its grant.
fn issue(fixture: &Fixture, credential: &str) -> std::path::PathBuf {
    let issued = Broker::open(&fixture.env)
        .unwrap()
        .unwrap()
        .issue(&IssueRequest {
            credential: credential.to_owned(),
            session: SESSION.to_owned(),
            holder: None,
            parent: None,
            delegation: None,
        })
        .unwrap();
    fixture
        .env
        .state
        .join("broker")
        .join("grants")
        .join(format!("{}.json", issued.grant.id))
}

const FOR_SESSION: &[&str] = &["broker", "verify", "--session", SESSION, "--budget", "1"];
const FOR_ALL: &[&str] = &["broker", "verify", "--budget", "1"];

#[test]
fn verify_exits_0_only_for_what_the_log_shows_proven_dead() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    issue(&fixture, "shop-push");
    fixture.read_web(SESSION);
    // The hook did all the work, so this run has none.
    let (success, output) = run(&fixture, FOR_SESSION);
    assert!(success, "{output}");
    assert!(output.contains("nothing left to prove"), "{output}");
    let (success, output) = run(&fixture, FOR_ALL);
    assert!(success, "{output}");

    let (success, output) = run(
        &fixture,
        &["broker", "verify", "--session", "no-such-session"],
    );
    assert!(!success, "an unknown session is an error: {output}");
}

#[test]
fn verify_exits_1_for_a_credential_the_user_must_rotate() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    issue(&fixture, "manifest");
    fixture.read_web(SESSION);
    let (success, output) = run(&fixture, FOR_SESSION);
    assert!(!success, "{output}");
    assert!(output.contains("NOT revoked"), "{output}");
    // Nothing is open, so checking every session does not fail for good; it says what it left.
    let (success, output) = run(&fixture, FOR_ALL);
    assert!(success, "{output}");
    assert!(output.contains("1 closed without proof"), "{output}");
}

#[test]
fn verify_exits_1_after_an_error_and_while_a_revocation_is_open() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let grant = issue(&fixture, "shop-push");
    fixture.github.state.lock().unwrap().probe_status = Some(502);
    fixture.read_web(SESSION);
    for args in [FOR_SESSION, FOR_ALL] {
        let (success, output) = run(&fixture, args);
        assert!(!success, "{output}");
    }
    // A record that cannot be read may hold an open revocation.
    std::fs::write(&grant, "not JSON").unwrap();
    let (success, output) = run(&fixture, FOR_ALL);
    assert!(!success, "{output}");
    assert!(output.contains("cannot be read"), "{output}");
}

#[test]
fn status_reads_files_and_retries_nothing() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let grant = issue(&fixture, "shop-push");
    fixture.github.state.lock().unwrap().ignore_revoke = true;
    fixture.read_web(SESSION);
    let (requests, stored) = (
        fixture.github.server.requests().len(),
        std::fs::read(&grant).unwrap(),
    );
    let (_, output) = run(&fixture, &["broker", "status"]);
    assert!(
        output.contains("STILL WORKING when last probed"),
        "{output}"
    );
    assert_eq!(fixture.github.server.requests().len(), requests);
    assert_eq!(std::fs::read(&grant).unwrap(), stored);
}

#[test]
fn a_log_with_an_event_of_an_unknown_kind_is_refused() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let log = fixture.env.store().session_dir(SESSION).join("log.jsonl");
    let text = std::fs::read_to_string(&log).unwrap();
    let mut entry: Value = serde_json::from_str(text.lines().last().unwrap()).unwrap();
    entry["event"]["body"] = json!({ "type": "from_the_future" });
    std::fs::write(&log, format!("{text}{entry}\n")).unwrap();
    let (success, output) = run(&fixture, &["guard", "log", SESSION]);
    assert!(!success && output.contains("from_the_future"), "{output}");
}

/// The log is what `verify` goes by, but one that was deleted shows nothing at all.
#[test]
fn verify_exits_1_while_a_revocation_is_pending_that_the_log_does_not_show() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    issue(&fixture, "shop-push");
    fixture.github.state.lock().unwrap().probe_status = Some(502);
    fixture.read_web(SESSION);
    let log = fixture.env.store().session_dir(SESSION).join("log.jsonl");
    std::fs::remove_file(log).unwrap();
    let (success, output) = run(&fixture, FOR_SESSION);
    assert!(!success, "{output}");
    assert!(!output.contains("nothing left to prove"), "{output}");
}

/// The log still shows the revocation as open, though the broker's record of it is gone.
#[test]
fn verify_exits_1_every_time_while_a_log_shows_a_revocation_without_a_record() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let grant = issue(&fixture, "shop-push");
    fixture.github.state.lock().unwrap().probe_status = Some(502);
    fixture.read_web(SESSION);
    std::fs::remove_file(grant).unwrap();
    for _ in 0..3 {
        for args in [FOR_ALL, FOR_SESSION] {
            let (success, output) = run(&fixture, args);
            assert!(!success, "{output}");
            assert!(!output.contains("no revocation is open"), "{output}");
            assert!(output.contains("revoke it at its issuer"), "{output}");
        }
    }
}

/// Closed without proof, it is not pending any more, and a deleted log says nothing of it.
#[test]
fn verify_exits_1_for_a_revocation_closed_without_proof_that_the_log_does_not_show() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    issue(&fixture, "manifest");
    fixture.read_web(SESSION);
    let (success, output) = run(&fixture, FOR_SESSION);
    assert!(!success && output.contains("1 credential(s)"), "{output}");
    let log = fixture.env.store().session_dir(SESSION).join("log.jsonl");
    std::fs::remove_file(log).unwrap();
    let (success, output) = run(&fixture, FOR_SESSION);
    assert!(!success, "{output}");
    assert!(output.contains("rotate it: cannot be revoked"), "{output}");
}

/// Neither the log nor the broker's records say then what became of it. Nor does the damaged file say
/// whose it is, so it fails the command for any session.
#[test]
fn verify_exits_1_and_names_a_grant_that_cannot_be_read() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let grant = issue(&fixture, "manifest");
    fixture.read_web(SESSION);
    std::fs::write(&grant, "{").unwrap();
    let log = fixture.env.store().session_dir(SESSION).join("log.jsonl");
    std::fs::remove_file(log).unwrap();
    for args in [FOR_SESSION, FOR_ALL] {
        let (success, output) = run(&fixture, args);
        assert!(!success, "{output}");
        let name = grant.file_name().unwrap().to_string_lossy();
        assert!(output.contains(&*name), "{output}");
        assert!(output.contains("may belong to any session"), "{output}");
    }
}

/// A record can be damaged or lost while its credential works.
#[test]
fn status_does_not_say_that_nothing_was_issued() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let grant = issue(&fixture, "manifest");
    std::fs::write(&grant, "").unwrap();
    for args in [&["broker", "status"][..], &["broker", "status", "--json"]] {
        let (success, output) = run(&fixture, args);
        assert!(!success, "{output}");
        assert!(output.contains(grant.to_str().unwrap()), "{output}");
    }
    std::fs::remove_file(&grant).unwrap();
    let (success, output) = run(&fixture, &["broker", "status"]);
    assert!(success, "{output}");
    assert!(output.contains("no readable record"), "{output}");
}

/// The log names the request. What the guard kept beside it is gone, and so is the queue.
#[test]
fn verify_finds_a_request_without_the_sessions_record() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    fixture.github.state.lock().unwrap().ignore_revoke = true;
    issue(&fixture, "shop-push");
    fixture.read_web_with(SESSION, &sanitaire_guard::NoRevoker);
    let dir = fixture.env.store().session_dir(SESSION);
    std::fs::remove_file(dir.join("session.json")).unwrap();
    std::fs::remove_file(dir.join("revocations.jsonl")).unwrap();
    let held = fixture.env.state.join("broker/held").join(SESSION);
    std::fs::remove_file(held).unwrap();
    let (success, output) = run(&fixture, FOR_ALL);
    assert!(!success, "{output}");
    assert!(output.contains(SESSION), "{output}");
    assert!(!output.contains("no revocation is open"), "{output}");
}

/// Nobody can revoke it, whether a fence asked for that before the file went or a person after.
#[test]
fn verify_says_that_a_static_secret_works_without_the_sessions_record() {
    for asked_before in [true, false] {
        let fixture = Fixture::new();
        fixture.start(SESSION);
        let path = issue(&fixture, "manifest");
        if asked_before {
            fixture.read_web_with(SESSION, &sanitaire_guard::NoRevoker);
        }
        let dir = fixture.env.store().session_dir(SESSION);
        std::fs::remove_file(dir.join("session.json")).unwrap();
        if !asked_before {
            let id = path.file_stem().unwrap().to_string_lossy().into_owned();
            let broker = Broker::open(&fixture.env).unwrap().unwrap();
            let _ = broker.revoke(&[id], std::time::Duration::from_secs(2));
        }
        let (success, output) = run(&fixture, FOR_SESSION);
        assert!(!success, "{output}");
        assert!(output.contains("rotate it: cannot be revoked"), "{output}");
        let (success, output) = run(&fixture, FOR_ALL);
        assert!(success, "{output}");
        assert!(output.contains("1 closed without proof"), "{output}");
    }
}

/// Nor does it send anybody to a command that cannot revoke it either.
#[test]
fn verify_says_to_rotate_a_static_secret_whose_request_may_be_lost() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let path = issue(&fixture, "manifest");
    let id = path.file_stem().unwrap().to_string_lossy().into_owned();
    std::fs::remove_dir_all(fixture.env.store().session_dir(SESSION)).unwrap();
    let (success, output) = run(&fixture, FOR_ALL);
    assert!(!success, "{output}");
    assert!(output.contains("rotate it"), "{output}");
    assert!(!output.contains("revokes it"), "{output}");

    // The other half of what it says.
    assert!(output.contains(&format!("broker revoke {id}")), "{output}");
    let broker = Broker::open(&fixture.env).unwrap().unwrap();
    let _ = broker.revoke(&[id], std::time::Duration::from_secs(2));
    let (success, output) = run(&fixture, FOR_ALL);
    assert!(success, "{output}");
    assert!(output.contains("1 closed without proof"), "{output}");
}

/// The broker's own record says then what became of them. A session nobody knows is still an error.
#[test]
fn verify_goes_by_the_brokers_record_without_the_sessions() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    let path = issue(&fixture, "shop-push");
    let id = path.file_stem().unwrap().to_string_lossy().into_owned();
    let dir = fixture.env.store().session_dir(SESSION);
    std::fs::remove_file(dir.join("session.json")).unwrap();
    // It still works, and a request for it may have been lost with the file.
    let (success, output) = run(&fixture, FOR_SESSION);
    assert!(!success, "{output}");
    assert!(!output.contains("nothing left to prove"), "{output}");
    assert!(output.contains(&format!("broker revoke {id}")), "{output}");
    fixture.github.state.lock().unwrap().fail_revokes = usize::MAX;
    let broker = Broker::open(&fixture.env).unwrap().unwrap();
    let _ = broker.revoke(&[id], std::time::Duration::from_secs(2));
    for args in [FOR_SESSION, FOR_ALL] {
        let (success, output) = run(&fixture, args);
        assert!(!success, "{output}");
        assert!(
            output.contains("credential://broker/shop-push/"),
            "{output}"
        );
    }
    fixture.github.state.lock().unwrap().fail_revokes = 0;
    let (success, output) = run(&fixture, &["broker", "verify", "--session", SESSION]);
    assert!(success, "{output}");
    assert!(output.contains("no receipt"), "{output}");
    assert_eq!(fixture.github.live_tokens(), 0);
    let (success, output) = run(&fixture, &["broker", "verify", "--session", "nobodys"]);
    assert!(!success, "{output}");
    assert!(output.contains("no session"), "{output}");
}

/// A log that no longer names a credential may have held a request to revoke it.
#[test]
fn verify_gives_no_all_clear_for_a_credential_the_log_does_not_name() {
    for lost in ["log.jsonl", "both files", "directory"] {
        let fixture = Fixture::new();
        fixture.start(SESSION);
        let path = issue(&fixture, "shop-push");
        let id = path.file_stem().unwrap().to_string_lossy().into_owned();
        // Asked for in the log and the queue only.
        fixture.read_web_with(SESSION, &sanitaire_guard::NoRevoker);
        let dir = fixture.env.store().session_dir(SESSION);
        if lost == "directory" {
            std::fs::remove_dir_all(&dir).unwrap();
        } else {
            std::fs::remove_file(dir.join("log.jsonl")).unwrap();
            std::fs::remove_file(dir.join("revocations.jsonl")).unwrap();
        }
        if lost == "both files" {
            std::fs::remove_file(dir.join("session.json")).unwrap();
        }
        // A resume makes the files anew, and the session is clean.
        if lost != "log.jsonl" {
            fixture.start(SESSION);
            // Its id elsewhere in the new log does not make that name the credential.
            let named = json!({ "agent_id": id, "agent_type": "Explore" });
            fixture.hook(SESSION, "SubagentStart", &named);
            let log = std::fs::read_to_string(dir.join("log.jsonl")).unwrap();
            assert!(log.contains(&id), "{log}");
        }
        for args in [FOR_SESSION, FOR_ALL] {
            let (success, output) = run(&fixture, args);
            if lost == "log.jsonl" {
                // Still known to be exposed.
                assert!(success, "{output}");
                assert_eq!(fixture.github.live_tokens(), 0, "{output}");
                continue;
            }
            assert!(!success, "{lost}: {output}");
            assert!(output.contains("may be lost"), "{lost}: {output}");
            assert!(output.contains(&format!("broker revoke {id}")), "{output}");
            assert!(!output.contains("nothing left"), "{lost}: {output}");
            assert!(!output.contains("no revocation is open"), "{output}");
        }
    }
}

/// A resume made the session's files anew. They never heard of the request.
#[test]
fn verify_is_done_with_a_dead_credential_whose_log_was_lost() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    issue(&fixture, "shop-push");
    fixture.github.state.lock().unwrap().fail_revokes = usize::MAX;
    fixture.read_web(SESSION);
    std::fs::remove_dir_all(fixture.env.store().session_dir(SESSION)).unwrap();
    fixture.start(SESSION);
    for args in [FOR_SESSION, FOR_ALL] {
        let (success, output) = run(&fixture, args);
        assert!(!success, "it still works: {output}");
    }
    fixture.github.state.lock().unwrap().fail_revokes = 0;
    for _ in 0..2 {
        let (success, output) = run(&fixture, &["broker", "verify", "--session", SESSION]);
        assert!(success, "{output}");
        assert_eq!(fixture.github.live_tokens(), 0);
    }
    let (success, output) = run(&fixture, FOR_ALL);
    assert!(success, "{output}");
}

/// Nothing is wrong, but the credential works.
#[test]
fn verify_says_how_many_credentials_nobody_asked_to_revoke() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    issue(&fixture, "shop-push");
    let dir = fixture.env.store().session_dir(SESSION);
    for anew in [false, true] {
        if anew {
            // The log names the credential and shows no request.
            std::fs::remove_file(dir.join("session.json")).unwrap();
            fixture.start(SESSION);
        }
        for args in [FOR_SESSION, FOR_ALL] {
            let (success, output) = run(&fixture, args);
            assert!(success, "{output}");
            assert!(
                output.contains("1 credential(s) may still work"),
                "{output}"
            );
        }
    }
    fixture.read_web(SESSION);
    for args in [FOR_SESSION, FOR_ALL] {
        let (success, output) = run(&fixture, args);
        assert!(success, "{output}");
        assert!(!output.contains("may still work"), "{output}");
    }
}

/// The log never names a credential that was refused after it was minted.
#[test]
fn verify_and_status_show_a_refused_credential_that_may_still_work() {
    let fixture = std::sync::Arc::new(Fixture::new());
    fixture.start(SESSION);
    let exposed = fixture.clone();
    *fixture.github.at_mint.lock().unwrap() = Some(Box::new(move || {
        exposed.read_web(SESSION);
        exposed.github.state.lock().unwrap().fail_revokes = usize::MAX;
    }));
    let refused = Broker::open(&fixture.env)
        .unwrap()
        .unwrap()
        .issue(&IssueRequest {
            credential: "shop-push".to_owned(),
            session: SESSION.to_owned(),
            holder: None,
            parent: None,
            delegation: None,
        });
    assert!(refused.is_err());
    for args in [FOR_SESSION, FOR_ALL] {
        let (success, output) = run(&fixture, args);
        assert!(!success, "{output}");
        assert!(
            output.contains("credential://broker/shop-push/"),
            "{output}"
        );
    }
    let (_, output) = run(&fixture, &["broker", "status"]);
    assert!(output.contains("revocation requested"), "{output}");
    assert!(output.contains("never handed out"), "{output}");
    assert!(output.contains("minted for"), "{output}");
    assert!(!output.contains("held by"), "{output}");
    fixture.github.state.lock().unwrap().fail_revokes = 0;
    let (success, output) = run(&fixture, &["broker", "verify", "--budget", "10"]);
    assert!(success, "{output}");
    assert_eq!(fixture.github.live_tokens(), 0);
}

#[test]
fn status_escapes_what_a_server_or_a_record_says() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    issue(&fixture, "shop-push");
    let broker = Broker::open(&fixture.env).unwrap().unwrap();
    let mut grant = broker.store().read_grants().0.remove(0);
    let hostile = "\u{1b}[2Jgone\u{202e}";
    let mut revocation = sanitaire_broker::store::Revocation {
        error: Some(hostile.to_owned()),
        ..Default::default()
    };
    let mut probe = grant.baseline.clone().unwrap();
    probe.observed = hostile.to_owned();
    revocation.probes.push(probe);
    grant.revocation = Some(revocation);
    grant.holder.push_str(hostile);
    grant.credential.push_str(hostile);
    grant.parent = Some(hostile.to_owned());
    broker.store().save(&grant).unwrap();
    let output = text(&command(&fixture, &["broker", "status"]).output().unwrap());
    assert!(!output.contains(['\u{1b}', '\u{202e}']), "{output:?}");
    assert_eq!(output.matches("gone").count(), 5, "{output:?}");
}
