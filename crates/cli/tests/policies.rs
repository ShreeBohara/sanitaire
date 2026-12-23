//! Added policies that exceed a limit (§6.6), through the `sanitaire` program: from the user's
//! configuration, from a repository's, and from the gateway's policies file. Whatever needs a
//! decision is refused, and the refusal names the limit. `mcp_cli.rs` has the launcher's test.

#![allow(clippy::unwrap_used, clippy::expect_used, missing_docs)]

use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Output, Stdio},
};

use serde_json::json;

/// A policy that has `levels` brackets open at once, and forbids nothing.
fn nested(levels: usize) -> String {
    let inner = levels - 1;
    format!(
        "forbid (principal, action, resource) when {{ {}false{} }};",
        "(".repeat(inner),
        ")".repeat(inner)
    )
}

fn sanitaire(home: &Path, args: &[&str], stdin: &str) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_sanitaire"))
        .args(args)
        .env_remove("CLAUDECODE")
        .env("SANITAIRE_HOME", home.join(".sanitaire"))
        .env("HOME", home)
        .env("CLAUDE_PROJECT_DIR", home.join("app"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A program that ends without reading its input closes the pipe.
    let _ = child.stdin.take().unwrap().write_all(stdin.as_bytes());
    child.wait_with_output().unwrap()
}

/// What the guard answers to `npm publish` when `file`, below the user's home, holds `policy`.
fn hook(file: &str, policy: &str) -> Output {
    let home = tempfile::tempdir().unwrap();
    let app = home.path().join("app");
    fs::create_dir_all(&app).unwrap();
    let path = home.path().join(file);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, format!("[policy]\ncedar = '''\n{policy}\n'''\n")).unwrap();
    let call = json!({
        "session_id": "f00d-policy-limits",
        "hook_event_name": "PreToolUse",
        "cwd": app,
        "permission_mode": "default",
        "tool_name": "Bash",
        "tool_input": { "command": "npm publish" },
        "tool_use_id": "t1",
    });
    sanitaire(home.path(), &["guard", "hook"], &call.to_string())
}

#[test]
fn the_guard_blocks_what_it_must_check_while_a_policy_exceeds_a_limit() {
    for file in [".sanitaire/guard.toml", "app/.sanitaire/guard.toml"] {
        let accepted = hook(file, &nested(32));
        assert_eq!(accepted.status.code(), Some(0), "{file}: {accepted:?}");
        let refused = hook(file, &nested(33));
        assert_eq!(refused.status.code(), Some(2), "{file}: {refused:?}");
        let why = String::from_utf8_lossy(&refused.stderr);
        assert!(why.contains("a policy nests too deeply"), "{file}: {why}");
    }
}

#[test]
fn the_gateways_configuration_does_not_check_while_a_policy_exceeds_a_limit() {
    let home = tempfile::tempdir().unwrap();
    let policies = home.path().join("policies.cedar");
    let config = home.path().join("gateway.toml");
    fs::write(
        &config,
        format!(
            "[gateway]\nid = \"spiffe://example.org/gateway\"\nlisten = \"127.0.0.1:0\"\npolicies = '{}'\n",
            policies.display()
        ),
    )
    .unwrap();
    let check = |policy: &str| {
        fs::write(&policies, policy).unwrap();
        let path = config.to_str().unwrap();
        sanitaire(home.path(), &["gateway", "check", "--config", path], "")
    };
    let accepted = check(&nested(32));
    assert_eq!(accepted.status.code(), Some(0), "{accepted:?}");
    let refused = check(&nested(33));
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    let why = String::from_utf8_lossy(&refused.stderr);
    assert!(why.contains("a policy nests too deeply"), "{why}");
}
