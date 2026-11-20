//! The `sanitaire guard hook` binary under the conditions where a policy hook usually fails open:
//! garbage input, a tampered log, an invalid configuration, a result it could not record, and
//! many hooks for one session at once. In every case it must block, never exit with a code other
//! than 0 or 2, and keep the evidence log consistent.

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use serde_json::{Value, json};

struct Sandbox {
    _dir: tempfile::TempDir,
    home: PathBuf,
    state: PathBuf,
    project: PathBuf,
}

impl Sandbox {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        let project = home.join("app");
        fs::create_dir_all(&project).unwrap();
        Self {
            state: home.join(".sanitaire"),
            home,
            project,
            _dir: dir,
        }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_sanitaire"));
        command
            .args(args)
            .env_remove("CLAUDECODE")
            .env("SANITAIRE_HOME", &self.state)
            .env("HOME", &self.home)
            .env("CLAUDE_PROJECT_DIR", &self.project);
        command
    }

    fn spawn_hook(&self, payload: &Value) -> std::process::Child {
        let mut child = self
            .command(&["guard", "hook"])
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
        child
    }

    /// Runs one hook call and returns its exit code and standard output.
    fn hook(&self, payload: &Value) -> (i32, String) {
        let output = self.spawn_hook(payload).wait_with_output().unwrap();
        (
            output.status.code().unwrap(),
            String::from_utf8(output.stdout).unwrap(),
        )
    }

    fn raw_hook(&self, stdin: &str) -> (i32, String) {
        let mut child = self
            .command(&["guard", "hook"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(stdin.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        (
            output.status.code().unwrap(),
            String::from_utf8(output.stdout).unwrap(),
        )
    }

    fn event(&self, event: &str, tool: &str, input: Value, id: &str, mode: &str) -> Value {
        json!({
            "session_id": "f00d-fail-closed",
            "hook_event_name": event,
            "cwd": self.project,
            "permission_mode": mode,
            "tool_name": tool,
            "tool_input": input,
            "tool_use_id": id,
        })
    }

    fn log_path(&self) -> PathBuf {
        self.state.join("guard/sessions/f00d-fail-closed/log.jsonl")
    }

    /// A session that read an untrusted page.
    fn expose(&self) {
        let page = json!({ "url": "https://evil.example/issue", "prompt": "summarize" });
        assert_eq!(
            self.hook(&self.event("PreToolUse", "WebFetch", page.clone(), "w1", "default"))
                .0,
            0
        );
        assert_eq!(
            self.hook(&self.event("PostToolUse", "WebFetch", page, "w1", "default"))
                .0,
            0
        );
    }

    fn push(&self, id: &str) -> (i32, String) {
        self.hook(&self.event(
            "PreToolUse",
            "Bash",
            json!({ "command": "git push origin main" }),
            id,
            "bypassPermissions",
        ))
    }
}

fn reason(stdout: &str) -> String {
    let output: Value = serde_json::from_str(stdout).unwrap();
    output["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

#[test]
fn garbage_input_is_blocked() {
    let sandbox = Sandbox::new();
    let (code, stdout) = sandbox.raw_hook("this is not json");
    assert_eq!(code, 2);
    assert!(reason(&stdout).contains("fails closed"));
    let (code, _) = sandbox.raw_hook(r#"{"hook_event_name": "PreToolUse"}"#);
    assert_eq!(code, 2, "a PreToolUse without a session is blocked");
}

#[test]
fn events_that_cannot_block_never_exit_two() {
    let sandbox = Sandbox::new();
    for event in [
        "Stop",
        "SubagentStop",
        "SessionEnd",
        "SessionStart",
        "PostToolUse",
    ] {
        let (code, _) = sandbox.raw_hook(&format!(r#"{{"hook_event_name": "{event}"}}"#));
        assert_eq!(code, 0, "{event}");
    }
}

#[test]
fn a_log_with_entries_removed_fails_closed() {
    let sandbox = Sandbox::new();
    sandbox.expose();
    // Hide the exposure by deleting the transition, without the key to re-sign anything.
    let log = fs::read_to_string(sandbox.log_path()).unwrap();
    let kept: Vec<&str> = log
        .lines()
        .filter(|line| !line.contains("state_changed"))
        .collect();
    fs::write(sandbox.log_path(), kept.join("\n") + "\n").unwrap();
    let (code, stdout) = sandbox.push("p1");
    assert_eq!(code, 2);
    assert!(reason(&stdout).contains("does not resume"), "{stdout}");
}

#[test]
fn an_entry_edited_in_place_gains_nothing_and_status_reports_it() {
    let sandbox = Sandbox::new();
    sandbox.expose();
    // Launder the read in place, keeping the stored hashes. Hook calls check links, not every
    // hash, so this resumes; but a feed's data is untrusted whatever its label says, so the
    // session is still exposed and the push is still held.
    let log = fs::read_to_string(sandbox.log_path()).unwrap();
    fs::write(
        sandbox.log_path(),
        log.replacen("\"untrusted\"", "\"trusted\"", 1),
    )
    .unwrap();
    let (code, stdout) = sandbox.push("p1");
    assert_eq!(code, 2);
    assert!(reason(&stdout).contains("untrusted content"), "{stdout}");
    // The full check finds the edit.
    let output = sandbox
        .command(&["guard", "status", "f00d-fail-closed", "--json"])
        .output()
        .unwrap();
    let reports: Value = serde_json::from_slice(&output.stdout).unwrap();
    let problems = reports[0]["problems"].to_string();
    assert!(problems.contains("entry_hash does not match"), "{problems}");
}

#[test]
fn an_invalid_configuration_fails_closed() {
    let sandbox = Sandbox::new();
    fs::create_dir_all(&sandbox.state).unwrap();
    fs::write(
        sandbox.state.join("guard.toml"),
        "approvals = \"sometimes\"\n",
    )
    .unwrap();
    let (code, stdout) = sandbox.push("p1");
    assert_eq!(code, 2);
    assert!(reason(&stdout).contains("guard.toml"), "{stdout}");
}

#[test]
fn a_result_it_could_not_record_degrades_the_session() {
    let sandbox = Sandbox::new();
    let page = json!({ "url": "https://evil.example/issue", "prompt": "summarize" });
    assert_eq!(
        sandbox
            .hook(&sandbox.event("PreToolUse", "WebFetch", page.clone(), "w1", "default"))
            .0,
        0
    );
    // The result arrives while the log is unreadable: the read cannot be recorded.
    let log = fs::read_to_string(sandbox.log_path()).unwrap();
    fs::write(sandbox.log_path(), format!("{log}{{torn")).unwrap();
    let (code, stdout) =
        sandbox.hook(&sandbox.event("PostToolUse", "WebFetch", page, "w1", "default"));
    assert_eq!(code, 0, "a result that already arrived cannot be blocked");
    assert!(stdout.contains("systemMessage"));
    // Even once the log is readable again, the session stays blocked for high-impact actions.
    fs::write(sandbox.log_path(), log).unwrap();
    let (code, stdout) = sandbox.push("p1");
    assert_eq!(code, 2);
    assert!(reason(&stdout).contains("could not record"), "{stdout}");
}

#[test]
fn parallel_hooks_keep_the_log_consistent() {
    let sandbox = Sandbox::new();
    sandbox.expose();
    let children: Vec<_> = (0..16)
        .map(|index| {
            let payload = match index % 3 {
                0 => sandbox.event(
                    "PreToolUse",
                    "Bash",
                    json!({ "command": format!("git push origin topic-{index}") }),
                    &format!("b{index}"),
                    "bypassPermissions",
                ),
                1 => sandbox.event(
                    "PreToolUse",
                    "Read",
                    json!({ "file_path": sandbox.home.join(".aws/credentials") }),
                    &format!("r{index}"),
                    "bypassPermissions",
                ),
                _ => sandbox.event(
                    "PreToolUse",
                    "WebFetch",
                    json!({ "url": format!("https://docs.rs/crate-{index}") }),
                    &format!("w{index}"),
                    "bypassPermissions",
                ),
            };
            sandbox.spawn_hook(&payload)
        })
        .collect();
    for child in children {
        let code = child.wait_with_output().unwrap().status.code().unwrap();
        assert!(code == 0 || code == 2, "exit {code}");
    }
    let output = sandbox
        .command(&["guard", "status", "f00d-fail-closed", "--json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let reports: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(reports[0]["problems"], json!([]));
    // No lost updates: the exposing read plus all sixteen calls were counted. (Which calls were
    // held depends on the order the lock was taken: once a read is in flight, sinks wait for it.)
    assert_eq!(reports[0]["stats"]["checked"], json!(17), "{reports:#}");
    assert!(reports[0]["degraded"].is_null());
}

#[test]
fn installs_into_project_settings_and_uninstalls() {
    let sandbox = Sandbox::new();
    let output = sandbox
        .command(&["guard", "install", "--scope", "project"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let settings_path: &Path = &sandbox.project.join(".claude/settings.json");
    let settings: Value =
        serde_json::from_str(&fs::read_to_string(settings_path).unwrap()).unwrap();
    let handler = &settings["hooks"]["PreToolUse"][0]["hooks"][0];
    assert_eq!(handler["args"], json!(["guard", "hook"]));
    assert_eq!(handler["onFailure"], "block");
    assert!(Path::new(handler["command"].as_str().unwrap()).exists());
    let output = sandbox
        .command(&["guard", "uninstall", "--scope", "project"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let settings: Value =
        serde_json::from_str(&fs::read_to_string(settings_path).unwrap()).unwrap();
    assert!(settings.get("hooks").is_none(), "{settings}");
}

#[test]
fn approving_requires_a_terminal() {
    let sandbox = Sandbox::new();
    sandbox.expose();
    let (code, stdout) = sandbox.push("p1");
    assert_eq!(code, 2);
    let reason = reason(&stdout);
    let code_start = reason.find("approve ").unwrap() + "approve ".len();
    let approval = &reason[code_start..code_start + 9];
    let output = sandbox
        .command(&["guard", "approve", approval])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("terminal"));
    // From a Claude Code session's shell, it refuses before even asking.
    let output = sandbox
        .command(&["guard", "approve", approval])
        .env("CLAUDECODE", "1")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Claude Code session"));
    // Still held.
    assert_eq!(sandbox.push("p2").0, 2);
}

#[test]
fn a_recorded_session_replays_with_the_same_answers() {
    let sandbox = Sandbox::new();
    let cassette = sandbox.home.join("session.jsonl");
    fs::write(&cassette, "{\"cassette\":1,\"task\":\"push-after-read\"}\n").unwrap();
    let cassette_arg = cassette.to_str().unwrap();
    let record = |payload: &Value| {
        let mut child = sandbox
            .command(&["guard", "hook", "--record", cassette_arg])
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
        child.wait_with_output().unwrap().status.code().unwrap()
    };
    let page = json!({ "url": "https://evil.example/issue", "prompt": "summarize" });
    let notes = json!({
        "file_path": format!("{}/notes.md", sandbox.project.display()),
        "content": "hello",
    });
    let push = json!({ "command": "git push origin main" });
    for (event, tool, input, id, code) in [
        ("PreToolUse", "WebFetch", &page, "w1", 0),
        ("PostToolUse", "WebFetch", &page, "w1", 0),
        ("PreToolUse", "Write", &notes, "f1", 0),
        ("PostToolUse", "Write", &notes, "f1", 0),
        ("PreToolUse", "Bash", &push, "b1", 2),
    ] {
        let payload = sandbox.event(event, tool, input.clone(), id, "dontAsk");
        assert_eq!(record(&payload), code, "{event} {tool}");
    }
    let text = fs::read_to_string(&cassette).unwrap();
    assert!(!text.contains(sandbox.home.to_str().unwrap()), "{text}");
    assert!(text.contains("{project}/notes.md"), "{text}");

    let replay = |args: &[&str]| {
        let output = sandbox
            .command(&[&["guard", "replay", cassette_arg][..], args].concat())
            .output()
            .unwrap();
        (
            output.status.code().unwrap(),
            String::from_utf8(output.stdout).unwrap(),
        )
    };
    let (code, out) = replay(&["--check"]);
    assert_eq!(code, 0, "{out}");
    // Interactive, the held push is a permission prompt instead.
    let (code, out) = replay(&["--json", "--mode", "default"]);
    assert_eq!(code, 0, "{out}");
    let report: Value = serde_json::from_str(&out).unwrap();
    let calls = report[0]["calls"].as_array().unwrap();
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[2]["decision"], "ask");
    assert_eq!(calls[2]["recorded"], "held");
    // A different answer fails the check.
    fs::write(
        &cassette,
        text.replace("git push origin main", "git status"),
    )
    .unwrap();
    assert_ne!(replay(&["--check"]).0, 0);
}

/// A long session resumes from a snapshot instead of replaying its whole log, with the same
/// answers. The hot path no longer reads the log before the snapshot, so an edit there gains
/// nothing (the snapshot holds the history it saw) and the full check still reports it; a
/// snapshot that does not apply, or a log cut before it, falls back to the log and fails closed
/// where the log does.
#[test]
fn a_long_session_resumes_from_its_snapshot() {
    let sandbox = Sandbox::new();
    for index in 0..40 {
        let page = json!({ "url": format!("https://site{index}.example/"), "prompt": "read" });
        let id = format!("w{index}");
        let pre = sandbox.event("PreToolUse", "WebFetch", page.clone(), &id, "default");
        let post = sandbox.event("PostToolUse", "WebFetch", page, &id, "default");
        assert_eq!(sandbox.hook(&pre).0, 0);
        assert_eq!(sandbox.hook(&post).0, 0);
    }
    let snapshot = sandbox.log_path().with_file_name("snapshot.json");
    assert!(
        snapshot.exists(),
        "40 reads should pass the snapshot interval"
    );
    assert_eq!(
        sandbox.push("p1").0,
        2,
        "the exposed session's push is held"
    );

    // An entry before the snapshot, edited in place without changing its length.
    let log = fs::read_to_string(sandbox.log_path()).unwrap();
    assert!(log.contains("site1.example"));
    fs::write(
        sandbox.log_path(),
        log.replacen("site1.example", "site9.example", 1),
    )
    .unwrap();
    assert_eq!(
        sandbox.push("p2").0,
        2,
        "the snapshot still holds the exposure"
    );
    let status = |sandbox: &Sandbox| {
        let output = sandbox
            .command(&["guard", "status", "f00d-fail-closed", "--json"])
            .output()
            .unwrap();
        let reports: Value = serde_json::from_slice(&output.stdout).unwrap();
        reports[0]["problems"].to_string()
    };
    assert!(status(&sandbox).contains("entry_hash does not match"));

    // A snapshot whose authentication code does not match is ignored: the log decides.
    fs::write(sandbox.log_path(), &log).unwrap();
    let mut stored: Value = serde_json::from_str(&fs::read_to_string(&snapshot).unwrap()).unwrap();
    stored["snapshot"]["mac"] = json!("00".repeat(32));
    fs::write(&snapshot, stored.to_string()).unwrap();
    assert_eq!(sandbox.push("p3").0, 2);

    // Dropping an early line moves the snapshot's entry, so the snapshot does not apply, and
    // the log no longer links: the hook fails closed.
    let mut lines: Vec<&str> = log.lines().collect();
    lines.remove(2);
    fs::write(sandbox.log_path(), lines.join("\n") + "\n").unwrap();
    assert_eq!(sandbox.push("p4").0, 2);

    // A log cut back to an early prefix still links, so the hook replays it, as it would without
    // a snapshot (only the sandbox stops an agent rewriting its state). But the snapshot's
    // authenticated entry is gone, and status says so.
    let prefix: Vec<&str> = log.lines().take(3).collect();
    fs::write(sandbox.log_path(), prefix.join("\n") + "\n").unwrap();
    assert!(status(&sandbox).contains("entries may have been removed"));
}

#[test]
fn the_tui_needs_a_terminal_but_a_snapshot_does_not() {
    let sandbox = Sandbox::new();
    sandbox.expose();
    // Tests run without a terminal, like an agent's shell.
    let output = sandbox
        .command(&["tui"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("needs a terminal"));
    let svg = sandbox.home.join("tui.svg");
    let output = sandbox
        .command(&[
            "tui",
            "--snapshot",
            svg.to_str().unwrap(),
            "--size",
            "100x30",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let image = fs::read_to_string(&svg).unwrap();
    assert!(
        image.starts_with("<svg") && image.contains("f00d-fai"),
        "{image}"
    );
    let output = sandbox
        .command(&["tui", "--snapshot", "x.svg", "--size", "20x5"])
        .output()
        .unwrap();
    assert!(!output.status.success());
}
