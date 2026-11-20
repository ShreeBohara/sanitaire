//! `sanitaire mcp run` as a real process in front of a real (shell) MCP server: the environment is
//! withheld, the credential arrives, and the relay works over real pipes.

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

#[path = "../../broker/tests/support/mod.rs"]
mod support;

use std::{
    io::{BufRead, BufReader, Write},
    process::{Command, Stdio},
};

use serde_json::{Value, json};
use support::Fixture;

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
