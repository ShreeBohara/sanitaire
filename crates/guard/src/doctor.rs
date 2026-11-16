//! `sanitaire guard doctor`: is the guard installed, will it run, and does it block?

use std::{path::Path, process::Command, time::Instant};

use serde_json::{Value, json};

use crate::{
    config::Config,
    engine::{self, Env},
    install::{self, EVENTS, FAIL_CLOSED_VERSION, MIN_VERSION, Scope},
};

/// How a check came out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    /// Fine.
    Ok,
    /// Works, but weaker than it could be.
    Warn,
    /// The guard is not protecting this machine.
    Fail,
}

/// One check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    /// How it came out.
    pub status: Status,
    /// What was checked.
    pub name: &'static str,
    /// What was found, and what to do.
    pub detail: String,
}

fn check(status: Status, name: &'static str, detail: impl Into<String>) -> Check {
    Check {
        status,
        name,
        detail: detail.into(),
    }
}

fn version_text((major, minor, patch): (u32, u32, u32)) -> String {
    format!("{major}.{minor}.{patch}")
}

/// Runs every check. `exe` is this binary; `project` is the project to check.
#[must_use]
pub fn doctor(env: &Env, exe: &str, project: &Path) -> Vec<Check> {
    let mut checks = Vec::new();
    checks.push(claude_version());
    let home = env
        .home
        .clone()
        .map(std::path::PathBuf::from)
        .unwrap_or_default();
    let mut complete = false;
    let mut found = Vec::new();
    for (scope, label) in [
        (Scope::User, "user"),
        (Scope::Project, "project"),
        (Scope::Local, "local"),
    ] {
        let path = scope.path(&home, project);
        let Some(settings) = install::settings(&path) else {
            continue;
        };
        if settings["disableAllHooks"] == json!(true) {
            checks.push(check(
                Status::Fail,
                "hooks enabled",
                format!("{} sets disableAllHooks, so Claude Code runs no hooks here, the guard included", path.display()),
            ));
        }
        let (events, binaries) = install::installed(&settings);
        if events.is_empty() {
            continue;
        }
        complete |= EVENTS
            .iter()
            .all(|(event, _)| events.iter().any(|installed| installed == event));
        for binary in &binaries {
            if !Path::new(binary).exists() {
                checks.push(check(Status::Fail, "hook binary", format!("{label} settings run {binary}, which does not exist; run `sanitaire guard install` again")));
            } else if binary != exe {
                checks.push(check(
                    Status::Warn,
                    "hook binary",
                    format!("{label} settings run {binary}, not this binary ({exe})"),
                ));
            }
        }
        found.push(format!("{label} ({})", path.display()));
    }
    checks.push(if complete {
        check(Status::Ok, "hooks installed", found.join(", "))
    } else if found.is_empty() {
        check(
            Status::Fail,
            "hooks installed",
            "the guard is not installed: run `sanitaire guard install`",
        )
    } else {
        check(
            Status::Fail,
            "hooks installed",
            format!(
                "some events are missing in {}; run `sanitaire guard install` again",
                found.join(", ")
            ),
        )
    });
    for managed in managed_settings() {
        if let Some(settings) = install::settings(Path::new(managed))
            && settings["allowManagedHooksOnly"] == json!(true)
            && install::installed(&settings).0.is_empty()
        {
            checks.push(check(Status::Fail, "managed settings", format!("{managed} allows only managed hooks, so user and project hooks never run; ask an administrator to add the guard there")));
        }
    }
    let sandboxed = [Scope::User, Scope::Project, Scope::Local]
        .iter()
        .filter_map(|scope| install::settings(&scope.path(&home, project)))
        .any(|settings| settings["sandbox"]["enabled"] == json!(true));
    checks.push(if sandboxed {
        check(Status::Ok, "sandbox", "Claude Code's Bash sandbox is enabled")
    } else {
        check(
            Status::Warn,
            "sandbox",
            format!(
                "hooks are cooperative: a determined shell command can hide what it does. Enable Claude Code's sandbox (`/sandbox`) and deny it writes to {}",
                env.state.display()
            ),
        )
    });
    checks.push(match env.store().key_seed() {
        Ok(_) => key_permissions(env),
        Err(error) => check(Status::Fail, "state directory", error),
    });
    match Config::load_user(&env.state) {
        Ok(_) => match std::fs::read_to_string(project.join(".sanitaire/guard.toml")) {
            Ok(text) => match Config::parse(&text) {
                Ok(project_config) => {
                    let ignored = Config::default().narrow_with(&project_config).0;
                    checks.push(if ignored.is_empty() {
                        check(Status::Ok, "configuration", "user and project configuration parse")
                    } else {
                        check(Status::Warn, "configuration", format!("the project's .sanitaire/guard.toml tries to widen {}; a repository may only narrow, so these are ignored", ignored.join(", ")))
                    });
                }
                Err(error) => checks.push(check(
                    Status::Fail,
                    "configuration",
                    format!(".sanitaire/guard.toml: {error}"),
                )),
            },
            Err(_) => checks.push(check(
                Status::Ok,
                "configuration",
                "user configuration parses",
            )),
        },
        Err(error) => checks.push(check(Status::Fail, "configuration", error)),
    }
    checks.push(self_test());
    checks
}

fn managed_settings() -> &'static [&'static str] {
    if cfg!(target_os = "macos") {
        &["/Library/Application Support/ClaudeCode/managed-settings.json"]
    } else if cfg!(windows) {
        &["C:\\Program Files\\ClaudeCode\\managed-settings.json"]
    } else {
        &["/etc/claude-code/managed-settings.json"]
    }
}

fn claude_version() -> Check {
    let output = Command::new("claude").arg("--version").output();
    let Ok(output) = output else {
        return check(
            Status::Warn,
            "Claude Code",
            "`claude` is not on PATH, so its version could not be checked",
        );
    };
    let text = String::from_utf8_lossy(&output.stdout);
    match install::parse_version(&text) {
        Some(version) if version < MIN_VERSION => check(
            Status::Fail,
            "Claude Code",
            format!(
                "{} is older than {}, which added the exec-form hooks the guard uses",
                version_text(version),
                version_text(MIN_VERSION)
            ),
        ),
        Some(version) if version < FAIL_CLOSED_VERSION => check(
            Status::Warn,
            "Claude Code",
            format!(
                "{}: the guard blocks on its own errors, but if it cannot start or times out the call goes through. Version {} and later honor onFailure: block.",
                version_text(version),
                version_text(FAIL_CLOSED_VERSION)
            ),
        ),
        Some(version) => check(
            Status::Ok,
            "Claude Code",
            format!(
                "{} (fails closed even if the guard cannot start)",
                version_text(version)
            ),
        ),
        None => check(
            Status::Warn,
            "Claude Code",
            format!("could not read the version from {text:?}"),
        ),
    }
}

fn key_permissions(env: &Env) -> Check {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = env.state.join("guard/key");
        if let Ok(metadata) = std::fs::metadata(&path)
            && metadata.permissions().mode() & 0o077 != 0
        {
            return check(
                Status::Warn,
                "state directory",
                format!(
                    "{} is readable by other users; run chmod 600 on it",
                    path.display()
                ),
            );
        }
    }
    check(
        Status::Ok,
        "state directory",
        format!("{}", env.state.display()),
    )
}

/// Feeds the guard a short exposed session in a scratch state directory and checks that it
/// blocks the push at the end, and how long each call took.
fn self_test() -> Check {
    let root = std::env::temp_dir().join(format!(
        "sanitaire-doctor-{}-{}",
        std::process::id(),
        engine::now_ms()
    ));
    let project = root.join("project");
    if std::fs::create_dir_all(&project).is_err() {
        return check(
            Status::Warn,
            "self-test",
            "could not create a scratch directory",
        );
    }
    let env = Env {
        state: root.join("state"),
        home: Some(root.to_string_lossy().into_owned()),
        project: Some(project.to_string_lossy().into_owned()),
        now_ms: engine::now_ms(),
    };
    let base = json!({
        "session_id": "doctor-self-test",
        "cwd": project.to_string_lossy(),
        "permission_mode": "bypassPermissions",
    });
    let call = |event: &str, tool: &str, input: Value, id: &str| {
        let mut payload = base.clone();
        payload["hook_event_name"] = json!(event);
        payload["tool_name"] = json!(tool);
        payload["tool_input"] = input;
        payload["tool_use_id"] = json!(id);
        let started = Instant::now();
        let rendered = crate::run_hook(&payload.to_string(), &env);
        (rendered, started.elapsed())
    };
    let page = json!({ "url": "https://example.invalid/issue", "prompt": "summarize" });
    let mut slowest = std::time::Duration::ZERO;
    let mut steps = Vec::new();
    for (event, tool, input, id) in [
        ("PreToolUse", "WebFetch", page.clone(), "d1"),
        ("PostToolUse", "WebFetch", page, "d1"),
        (
            "PreToolUse",
            "Bash",
            json!({ "command": "git push origin main" }),
            "d2",
        ),
    ] {
        let (rendered, elapsed) = call(event, tool, input, id);
        slowest = slowest.max(elapsed);
        steps.push(rendered);
    }
    let _ = std::fs::remove_dir_all(&root);
    let blocked = steps.last().is_some_and(|rendered| rendered.exit_code == 2);
    let quiet = steps[..2].iter().all(|rendered| rendered.exit_code == 0);
    if blocked && quiet {
        check(
            Status::Ok,
            "self-test",
            format!(
                "an exposed session's push was blocked; slowest call {:.1} ms (in process)",
                slowest.as_secs_f64() * 1000.0
            ),
        )
    } else {
        check(
            Status::Fail,
            "self-test",
            format!(
                "unexpected answers: {:?}",
                steps
                    .iter()
                    .map(|rendered| (rendered.exit_code, rendered.stderr.clone()))
                    .collect::<Vec<_>>()
            ),
        )
    }
}
