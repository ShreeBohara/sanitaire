//! The guard on a system that has no thread to give. Only on Linux does a limit on a user's processes
//! cover threads too, so only there can a test force it.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used, missing_docs)]

use std::{
    fs,
    io::Write,
    os::unix::fs::MetadataExt,
    path::Path,
    process::{Command, Output, Stdio},
};

use serde_json::{Value, json};

/// Runs the hook on one event of the tool call `id`, after the shell command `before`.
fn hook(home: &Path, before: &str, event: &str, id: &str, tool: &str, input: &Value) -> Output {
    let mut child = Command::new("bash")
        .args(["-c", &format!(r#"{before} && exec "$0" guard hook"#)])
        .arg(env!("CARGO_BIN_EXE_sanitaire"))
        .env_remove("CLAUDECODE")
        .env("HOME", home)
        .env("SANITAIRE_HOME", home.join(".sanitaire"))
        .env("CLAUDE_PROJECT_DIR", home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let payload = json!({
        "session_id": "no-thread",
        "hook_event_name": event,
        "cwd": home,
        "permission_mode": "bypassPermissions",
        "tool_name": tool,
        "tool_input": input,
        "tool_use_id": id,
    });
    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(payload.to_string().as_bytes()).unwrap();
    drop(stdin);
    child.wait_with_output().unwrap()
}

#[test]
fn a_push_is_still_blocked_when_no_thread_can_start() {
    if fs::metadata("/proc/self").unwrap().uid() == 0 {
        eprintln!("skipped: the limit does not hold for root");
        return;
    }
    let home = tempfile::tempdir().unwrap();
    let page = json!({ "url": "https://evil.example/issue", "prompt": "summarize" });
    for event in ["PreToolUse", "PostToolUse"] {
        let read = hook(home.path(), "true", event, "read", "WebFetch", &page);
        assert_eq!(read.status.code(), Some(0), "{event}");
    }

    let push = json!({ "command": "git push origin main" });
    let answer = |before, id| hook(home.path(), before, "PreToolUse", id, "Bash", &push);
    assert_eq!(answer("true", "push").status.code(), Some(2), "exposed");
    let answer = answer("ulimit -u 1", "again");
    let said = String::from_utf8(answer.stderr).unwrap();
    assert!(said.contains("could not start a thread"), "{said}");
    assert_eq!(answer.status.code(), Some(2), "{said}");
}
