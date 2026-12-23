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

/// A policy whose brackets count for `brackets`, each closed before the next one opens.
fn bracketed(brackets: usize) -> String {
    let row = vec!["(true)"; brackets - 5].join(", ");
    format!("forbid (principal, action, resource) when {{ ![{row}].contains(true) }};")
}

/// A policy with `levels` tests for a type and a group, each to the left of the next.
fn tests_in_each_other(levels: usize) -> String {
    let test = |left: &str| format!("{left} is Sanitaire::Tool in Sanitaire::Tool::\"x\"");
    let condition = (1..levels).fold(test("resource"), |inner, _| {
        test(&format!("(if {inner} then resource else resource)"))
    });
    format!("forbid (principal, action, resource) when {{ {condition} }};")
}

/// A policy that compares with a string of `length` bytes.
fn long_string(length: usize) -> String {
    format!(
        "forbid (principal, action, resource) when {{ context.compartment == \"{}\" }};",
        "x".repeat(length)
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
        for (within, beyond, limit) in [
            (nested(32), nested(33), "a policy nests too deeply"),
            (
                bracketed(64),
                bracketed(65),
                "a policy holds too many brackets",
            ),
            (
                tests_in_each_other(6),
                tests_in_each_other(7),
                "a policy grows too large",
            ),
            (
                long_string(1024),
                long_string(1025),
                "a name or string is 1025 bytes long",
            ),
        ] {
            let accepted = hook(file, &within);
            assert_eq!(accepted.status.code(), Some(0), "{file}: {accepted:?}");
            let refused = hook(file, &beyond);
            assert_eq!(refused.status.code(), Some(2), "{file}: {refused:?}");
            let why = String::from_utf8_lossy(&refused.stderr);
            assert!(why.contains(limit), "{file}: {why}");
        }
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
