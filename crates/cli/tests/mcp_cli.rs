//! `sanitaire mcp run` as a real process in front of a real (shell) MCP server: the environment is
//! withheld, the credential arrives, and the relay works over real pipes.

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

#[path = "../../broker/tests/support/mod.rs"]
mod support;

use std::{
    io::{BufRead, BufReader, Write},
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

use sanitaire_guard::ops;
use sanitaire_schema::EventBody;
use serde_json::{Value, json};
use support::{Fixture, call_until, within_three_tries};

const SESSION: &str = "c7e1a9d3-5f20-4b86-8e4c-1d3b9a7f6e25";

/// A minimal MCP server in POSIX shell: it answers `initialize`, and reports from `tools/call`
/// which variables it can see.
const SERVER: &str = r#"
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9][0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-11-25","capabilities":{"tools":{}},"serverInfo":{"name":"sh","version":"0"}}}\n' "$id" ;;
    *'"method":"tools/call"'*)
      printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"token=%s secret=%s"}]}}\n' "$id" "${GITHUB_TOKEN:-none}" "${SECRET_FROM_PARENT:-none}" ;;
  esac
done
"#;

#[test]
fn the_launcher_withholds_the_environment_and_delivers_the_credential() {
    let fixture = Fixture::new();
    fixture.start(SESSION);
    // The launcher's parent is this test process: record that it runs the session, as the
    // SessionStart hook does for the Claude process.
    fixture
        .env
        .store()
        .record_claude_session(std::process::id(), SESSION)
        .unwrap();
    let script = fixture.root.path().join("server.sh");
    std::fs::write(&script, SERVER).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_sanitaire"))
        .args([
            "mcp",
            "run",
            "--name",
            "shop",
            "--credential",
            "shop-push=GITHUB_TOKEN",
            "--",
            "sh",
        ])
        .arg(&script)
        .env_remove("CLAUDECODE")
        .env("SANITAIRE_HOME", &fixture.env.state)
        .env("HOME", &fixture.home)
        .env("CLAUDE_PROJECT_DIR", &fixture.project)
        .env("CLAUDE_CODE_SESSION_ID", SESSION)
        .env("SECRET_FROM_PARENT", "do-not-pass")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut exchange = |message: Value| -> Value {
        writeln!(stdin, "{message}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    };
    let initialized = exchange(json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": { "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": { "name": "t", "version": "0" } } }));
    assert_eq!(initialized["result"]["serverInfo"]["name"], "sh");
    let called = exchange(json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/call",
        "params": { "name": "whoami", "arguments": {} } }));
    let text = called["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(text.starts_with("token=ghs_"), "{text}");
    assert!(text.ends_with("secret=none"), "{text}");
    assert_eq!(fixture.github.live_tokens(), 1);
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("withheld") && stderr.contains("SECRET_FROM_PARENT"),
        "{stderr}"
    );
    assert!(
        !stderr.contains("do-not-pass"),
        "names only, never values: {stderr}"
    );
    assert_eq!(
        fixture.github.live_tokens(),
        0,
        "revoked when the client went away"
    );
}

// ----- Signals ----------------------------------------------------------------------------------

/// A launcher whose server has been called once, and what keeps its input open.
fn started(fixture: &Fixture) -> (Child, std::process::ChildStdin) {
    fixture.start(SESSION);
    fixture
        .env
        .store()
        .record_claude_session(std::process::id(), SESSION)
        .unwrap();
    let script = fixture.root.path().join("server.sh");
    std::fs::write(&script, SERVER).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_sanitaire"))
        .args(["mcp", "run", "--credential", "shop-push=GITHUB_TOKEN"])
        .args(["--", "sh"])
        .arg(&script)
        .env_remove("CLAUDECODE")
        .env("SANITAIRE_HOME", &fixture.env.state)
        .env("HOME", &fixture.home)
        .env("CLAUDE_PROJECT_DIR", &fixture.project)
        .env("CLAUDE_CODE_SESSION_ID", SESSION)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    writeln!(
        stdin,
        "{}",
        json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize",
        "params": { "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": { "name": "t", "version": "0" } } })
    )
    .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(fixture.github.live_tokens(), 1, "{line}");
    (child, stdin)
}

fn signal(child: &Child, name: &str) {
    Command::new("kill")
        .args([name, &child.id().to_string()])
        .status()
        .unwrap();
}

fn requested(fixture: &Fixture) -> bool {
    ops::log(&fixture.env, SESSION)
        .unwrap()
        .iter()
        .any(|entry| matches!(entry.event.body, EventBody::RevocationRequested { .. }))
}

#[test]
fn a_signal_has_the_credential_revoked_before_the_launcher_leaves() {
    for (name, code) in [("-INT", 130), ("-TERM", 143)] {
        let fixture = Fixture::new();
        let (mut child, _stdin) = started(&fixture);
        signal(&child, name);
        assert_eq!(child.wait().unwrap().code(), Some(code));
        assert_eq!(fixture.github.live_tokens(), 0, "{name}");
    }
}

/// Claude Code's own timings (<https://code.claude.com/docs/en/mcp>): SIGINT, SIGTERM 100 ms later,
/// SIGKILL 400 ms after that. GitHub takes longer than that to answer, so what counts is that the
/// request is on record, and that another session's hook then carries it out.
#[test]
fn killed_at_claude_codes_timings_the_launcher_leaves_a_request_that_another_session_finishes() {
    within_three_tries(|| {
        let fixture = Fixture::new();
        let (mut child, _stdin) = started(&fixture);
        // While this is held GitHub takes requests and answers none; what it was sent has no effect.
        let mut silent = fixture.github.state.lock().unwrap();
        silent.ignore_revoke = true;

        let sent = Instant::now();
        signal(&child, "-INT");
        std::thread::sleep(Duration::from_millis(100).saturating_sub(sent.elapsed()));
        signal(&child, "-TERM");
        std::thread::sleep(Duration::from_millis(500).saturating_sub(sent.elapsed()));
        signal(&child, "-KILL");
        child.wait().unwrap();
        drop(silent);
        std::thread::sleep(Duration::from_millis(300));
        fixture.github.state.lock().unwrap().ignore_revoke = false;
        assert_eq!(fixture.github.live_tokens(), 1);
        if !requested(&fixture) {
            return Err("the request was not on record after half a second".to_owned());
        }

        let later = "e2f4a6c8-1b3d-4f5a-8c7e-9d0b2a4c6e80";
        fixture.start(later);
        call_until(&fixture, later, || fixture.github.live_tokens() == 0);
        assert_eq!(fixture.github.live_tokens(), 0);
        Ok(())
    });
}

/// What its death does to the launcher: no signal, and every pipe closed, standard error too. The
/// launcher says that it renews, and revokes both credentials when it finds the client gone.
#[test]
fn a_renewal_while_claude_code_dies_leaves_no_credential() {
    let fixture = Fixture::new();
    let (mut child, mut stdin) = started(&fixture);
    let grants = fixture.env.state.join("broker/grants");
    let path = std::fs::read_dir(grants).unwrap().next().unwrap().unwrap();
    let mut grant: Value = serde_json::from_slice(&std::fs::read(path.path()).unwrap()).unwrap();
    let now = sanitaire_guard::engine::now_ms();
    grant["issued_ms"] = json!(now - 3_300_000);
    grant["expires_ms"] = json!(now + 240_000);
    std::fs::write(path.path(), grant.to_string()).unwrap();
    drop(child.stderr.take());
    writeln!(
        stdin,
        "{}",
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/call",
            "params": { "name": "whoami", "arguments": {} } })
    )
    .unwrap();
    drop(stdin);
    child.wait().unwrap();
    assert_eq!(fixture.github.state.lock().unwrap().tokens.len(), 2);
    assert_eq!(fixture.github.live_tokens(), 0);
}

/// The gate decides on every credential, so none is issued while the project's policies exceed a
/// limit (§6.6).
#[test]
fn no_credential_is_issued_while_a_policy_exceeds_a_limit() {
    for (brackets, issued) in [(32, 1), (33, 0)] {
        let fixture = Fixture::new();
        fixture.start(SESSION);
        fixture
            .env
            .store()
            .record_claude_session(std::process::id(), SESSION)
            .unwrap();
        let project = std::path::Path::new(&fixture.project).join(".sanitaire");
        std::fs::create_dir_all(&project).unwrap();
        let (open, close) = ("(".repeat(brackets - 1), ")".repeat(brackets - 1));
        let policy = format!("forbid (principal, action, resource) when {{ {open}false{close} }};");
        std::fs::write(
            project.join("guard.toml"),
            format!("[policy]\ncedar = '{policy}'\n"),
        )
        .unwrap();
        let script = fixture.root.path().join("server.sh");
        std::fs::write(&script, SERVER).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_sanitaire"))
            .args(["mcp", "run", "--credential", "shop-push=GITHUB_TOKEN"])
            .args(["--", "sh"])
            .arg(&script)
            .env_remove("CLAUDECODE")
            .env("SANITAIRE_HOME", &fixture.env.state)
            .env("HOME", &fixture.home)
            .env("CLAUDE_PROJECT_DIR", &fixture.project)
            .env("CLAUDE_CODE_SESSION_ID", SESSION)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut answer = String::new();
        for message in [
            json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": { "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": { "name": "t", "version": "0" } } }),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": { "name": "whoami", "arguments": {} } }),
        ] {
            writeln!(stdin, "{message}").unwrap();
            answer.clear();
            stdout.read_line(&mut answer).unwrap();
        }
        drop(stdin);
        child.wait().unwrap();
        assert_eq!(
            fixture.github.state.lock().unwrap().tokens.len(),
            issued,
            "{brackets}: {answer}"
        );
        assert_eq!(answer.contains("nests too deeply"), issued == 0, "{answer}");
    }
}
