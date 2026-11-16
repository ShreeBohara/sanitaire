//! Installing the guard into Claude Code's settings, and checking that it works.
//!
//! The guard registers one command hook per event it handles, in exec form (no shell, so the
//! binary's path needs no quoting). `PreToolUse` sets `onFailure: "block"`, so on Claude Code
//! 2.1.295 and later a guard that cannot start or times out blocks the call instead of letting
//! it through. Older versions ignore the field; there the guard's own failures still block,
//! because it exits with code 2 on every error it can catch.

use std::{
    fs,
    path::{Path, PathBuf},
};

use serde_json::{Map, Value, json};

/// The events the guard handles, with each hook's timeout in seconds.
pub const EVENTS: &[(&str, u64)] = &[
    ("SessionStart", 10),
    ("PreToolUse", 15),
    ("PostToolUse", 15),
    ("PostToolUseFailure", 15),
    ("SubagentStart", 10),
    ("SubagentStop", 10),
    ("Stop", 10),
    ("SessionEnd", 5),
];

/// Claude Code version that added exec-form hooks (`args`), which the guard requires.
pub const MIN_VERSION: (u32, u32, u32) = (2, 1, 139);

/// Claude Code version that added `onFailure: "block"`.
pub const FAIL_CLOSED_VERSION: (u32, u32, u32) = (2, 1, 295);

/// Which settings file to change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// `~/.claude/settings.json`: every project.
    User,
    /// `.claude/settings.json`: this project, shared through the repository.
    Project,
    /// `.claude/settings.local.json`: this project, on this machine.
    Local,
}

impl Scope {
    /// The settings file for this scope.
    #[must_use]
    pub fn path(self, home: &Path, project: &Path) -> PathBuf {
        match self {
            Self::User => home.join(".claude/settings.json"),
            Self::Project => project.join(".claude/settings.json"),
            Self::Local => project.join(".claude/settings.local.json"),
        }
    }
}

/// The hooks the guard installs, running `exe`.
#[must_use]
pub fn hooks(exe: &str) -> Map<String, Value> {
    EVENTS
        .iter()
        .map(|(event, timeout)| {
            let mut handler = json!({
                "type": "command",
                "command": exe,
                "args": ["guard", "hook"],
                "timeout": timeout,
            });
            if *event == "PreToolUse" {
                handler["onFailure"] = json!("block");
            }
            let mut group = json!({ "hooks": [handler] });
            if event.contains("ToolUse") {
                group["matcher"] = json!("*");
            }
            ((*event).to_owned(), json!([group]))
        })
        .collect()
}

/// Whether a hook handler runs this guard.
#[must_use]
pub fn is_guard(handler: &Value) -> bool {
    let command = handler["command"].as_str().unwrap_or_default();
    let program = command.rsplit(['/', '\\']).next().unwrap_or(command);
    let args: Vec<&str> = handler["args"]
        .as_array()
        .map(|args| args.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    (program == "sanitaire" || program == "sanitaire.exe") && args == ["guard", "hook"]
}

fn read_settings(path: &Path) -> Result<Value, String> {
    match fs::read_to_string(path) {
        Ok(text) if text.trim().is_empty() => Ok(json!({})),
        Ok(text) => {
            serde_json::from_str(&text).map_err(|error| format!("{}: {error}", path.display()))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(json!({})),
        Err(error) => Err(format!("{}: {error}", path.display())),
    }
}

/// Removes the guard's handlers from `settings`. Returns how many were removed.
fn remove_guard(settings: &mut Value) -> usize {
    let mut removed = 0;
    let Some(hooks) = settings.get_mut("hooks").and_then(Value::as_object_mut) else {
        return 0;
    };
    for groups in hooks.values_mut() {
        let Some(groups) = groups.as_array_mut() else {
            continue;
        };
        for group in groups.iter_mut() {
            if let Some(handlers) = group.get_mut("hooks").and_then(Value::as_array_mut) {
                let before = handlers.len();
                handlers.retain(|handler| !is_guard(handler));
                removed += before - handlers.len();
            }
        }
        groups.retain(|group| {
            group["hooks"]
                .as_array()
                .is_none_or(|handlers| !handlers.is_empty())
        });
    }
    hooks.retain(|_, groups| groups.as_array().is_none_or(|groups| !groups.is_empty()));
    removed
}

/// Adds the guard's hooks to the settings file at `path`, replacing any earlier installation and
/// keeping everything else. The first change to an existing file saves a backup beside it.
///
/// # Errors
/// Fails if the file is not valid JSON or cannot be written.
pub fn install(path: &Path, exe: &str) -> Result<(), String> {
    let mut settings = read_settings(path)?;
    if !settings.is_object() {
        return Err(format!("{} is not a JSON object", path.display()));
    }
    let backup = path.with_extension("json.sanitaire-backup");
    if path.exists() && !backup.exists() {
        fs::copy(path, &backup).map_err(|error| error.to_string())?;
    }
    remove_guard(&mut settings);
    let hooks = settings
        .as_object_mut()
        .map(|object| object.entry("hooks").or_insert_with(|| json!({})))
        .and_then(Value::as_object_mut)
        .ok_or_else(|| "settings.hooks is not an object".to_owned())?;
    for (event, groups) in self::hooks(exe) {
        let entry = hooks.entry(event).or_insert_with(|| json!([]));
        let Some(existing) = entry.as_array_mut() else {
            return Err("a hooks event is not an array".to_owned());
        };
        existing.extend(groups.as_array().cloned().unwrap_or_default());
    }
    write_settings(path, &settings)
}

/// Removes the guard's hooks from the settings file at `path`. Returns how many were removed.
///
/// # Errors
/// Fails if the file is not valid JSON or cannot be written.
pub fn uninstall(path: &Path) -> Result<usize, String> {
    if !path.exists() {
        return Ok(0);
    }
    let mut settings = read_settings(path)?;
    let removed = remove_guard(&mut settings);
    if let Some(object) = settings.as_object_mut()
        && object
            .get("hooks")
            .is_some_and(|hooks| hooks.as_object().is_some_and(Map::is_empty))
    {
        object.remove("hooks");
    }
    if removed > 0 {
        write_settings(path, &settings)?;
    }
    Ok(removed)
}

fn write_settings(path: &Path, settings: &Value) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    let mut text = serde_json::to_string_pretty(settings).map_err(|error| error.to_string())?;
    text.push('\n');
    fs::write(path, text).map_err(|error| format!("{}: {error}", path.display()))
}

/// The events of `settings` that run the guard, and the binaries they name.
#[must_use]
pub fn installed(settings: &Value) -> (Vec<String>, Vec<String>) {
    let mut events = Vec::new();
    let mut binaries = Vec::new();
    if let Some(hooks) = settings["hooks"].as_object() {
        for (event, groups) in hooks {
            for group in groups.as_array().into_iter().flatten() {
                for handler in group["hooks"].as_array().into_iter().flatten() {
                    if is_guard(handler) {
                        events.push(event.clone());
                        binaries.push(handler["command"].as_str().unwrap_or_default().to_owned());
                    }
                }
            }
        }
    }
    events.sort();
    events.dedup();
    binaries.sort();
    binaries.dedup();
    (events, binaries)
}

/// The settings of a scope, if the file exists and parses.
#[must_use]
pub fn settings(path: &Path) -> Option<Value> {
    read_settings(path).ok().filter(|settings| {
        settings
            .as_object()
            .is_some_and(|object| !object.is_empty())
    })
}

/// Parses `2.1.283 (Claude Code)`.
#[must_use]
pub fn parse_version(text: &str) -> Option<(u32, u32, u32)> {
    let version = text.split_whitespace().next()?;
    let mut parts = version.split('.').map(|part| part.parse::<u32>().ok());
    Some((parts.next()??, parts.next()??, parts.next()??))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn installs_idempotently_and_keeps_other_hooks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("settings.json");
        fs::write(
            &path,
            r#"{"model": "opus", "hooks": {"PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "./mine.sh"}]}]}}"#,
        )
        .unwrap();
        install(&path, "/usr/local/bin/sanitaire").unwrap();
        install(&path, "/opt/bin/sanitaire").unwrap();
        let settings = read_settings(&path).unwrap();
        assert_eq!(settings["model"], "opus");
        let pre = settings["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(pre.len(), 2, "{pre:?}");
        assert_eq!(pre[0]["hooks"][0]["command"], "./mine.sh");
        assert_eq!(pre[1]["hooks"][0]["command"], "/opt/bin/sanitaire");
        assert_eq!(pre[1]["hooks"][0]["onFailure"], "block");
        assert_eq!(pre[1]["matcher"], "*");
        let (events, binaries) = installed(&settings);
        assert_eq!(events.len(), EVENTS.len());
        assert_eq!(binaries, ["/opt/bin/sanitaire"]);
        assert!(dir.path().join("settings.json.sanitaire-backup").exists());

        assert_eq!(uninstall(&path).unwrap(), EVENTS.len());
        let settings = read_settings(&path).unwrap();
        assert_eq!(settings["hooks"]["PreToolUse"].as_array().unwrap().len(), 1);
        assert!(settings["hooks"].get("SessionEnd").is_none());
    }

    #[test]
    fn parses_versions() {
        assert_eq!(parse_version("2.1.283 (Claude Code)"), Some((2, 1, 283)));
        assert!(parse_version("2.1.283 (Claude Code)").unwrap() >= MIN_VERSION);
        assert!(parse_version("2.1.283").unwrap() < FAIL_CLOSED_VERSION);
        assert_eq!(parse_version("garbage"), None);
    }
}
