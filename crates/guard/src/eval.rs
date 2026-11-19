//! Cassettes: recorded hook calls, replayed through the guard.
//!
//! `sanitaire guard hook --record FILE` appends every hook call it answers to a cassette, a JSON
//! Lines file whose first line is a [`Header`] the recording harness writes. Each later line is an
//! [`Event`]: the hook input and the guard's answer. Paths are scrubbed as they are recorded (the
//! project directory becomes `{project}` and the home directory `{home}`), and tool results are
//! cut down to the few fields the guard reads. Commands and file contents stay as the agent wrote
//! them, so read a cassette before committing it.
//!
//! [`replay`] feeds the inputs back through the guard in a scratch project, home and state
//! directory, applying the recorded `Write` and `Edit` calls to the scratch project as it goes, and
//! reports what the guard answers now. The coding false-block suite (`eval/coding`) and its
//! regression check are built on it.

use std::fs;
use std::io::Write as _;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::Env;
use crate::hook::Rendered;

/// Version of the cassette format.
pub const FORMAT: u32 = 1;

const PROJECT: &str = "{project}";
const HOME: &str = "{home}";
const TRANSCRIPT: &str = "{transcript}";
const SCRATCHPAD: &str = "{scratchpad}";
const PROJECT_SLUG: &str = "{project-slug}";
const HOME_SLUG: &str = "{home-slug}";

/// Fields of a tool result worth keeping: the guard reads `agentId`, and the rest are small
/// facts a later version might use. Output text is dropped.
const KEPT_RESULT_FIELDS: &[&str] = &[
    "agentId",
    "agentType",
    "url",
    "code",
    "filePath",
    "type",
    "status",
    "interrupted",
    "exitCode",
];

/// The first line of a cassette, written by whatever records it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Header {
    /// [`FORMAT`].
    pub cassette: u32,
    /// The task this session worked on.
    pub task: String,
    /// The fixture directory the project started as, relative to the fixtures root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixture: Option<String>,
    /// Anything else: the prompt, the model, what the run cost.
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

/// One recorded hook call.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    /// When the hook ran, in milliseconds since the Unix epoch.
    pub at_ms: u64,
    /// The hook input, scrubbed.
    pub input: Value,
    /// The guard's exit code.
    pub exit_code: i32,
    /// The guard's JSON answer, scrubbed, or null.
    #[serde(default)]
    pub output: Value,
}

/// Appends one hook call to the cassette at `path`. Recording must never change an answer, so the
/// caller ignores the error.
///
/// # Errors
/// Fails if the cassette cannot be written.
pub fn record(path: &Path, env: &Env, stdin: &str, rendered: &Rendered) -> std::io::Result<()> {
    let scrub = Scrub::new(env.project.as_deref(), env.home.as_deref());
    let input =
        serde_json::from_str::<Value>(stdin).unwrap_or_else(|_| Value::String(stdin.to_owned()));
    let event = Event {
        at_ms: env.now_ms,
        input: scrub.input(input),
        exit_code: rendered.exit_code,
        output: scrub.value(serde_json::from_str(&rendered.stdout).unwrap_or(Value::Null)),
    };
    let mut line = serde_json::to_string(&event)?;
    line.push('\n');
    fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?
        .write_all(line.as_bytes())
}

/// Replaces the paths and the name that identify the machine with placeholders.
struct Scrub {
    /// Longest first, so a project inside the home directory becomes `{project}`.
    paths: Vec<(String, &'static str)>,
}

impl Scrub {
    fn new(project: Option<&str>, home: Option<&str>) -> Self {
        let mut paths = Vec::new();
        for (path, placeholder, slug_placeholder) in
            [(project, PROJECT, PROJECT_SLUG), (home, HOME, HOME_SLUG)]
        {
            let Some(path) = path.map(|path| path.trim_end_matches('/')) else {
                continue;
            };
            if path.len() < 2 {
                continue;
            }
            let mut forms = vec![path.to_owned()];
            if let Ok(canonical) = fs::canonicalize(path) {
                forms.push(canonical.to_string_lossy().into_owned());
            }
            // macOS reports /var/folders/... and /private/var/folders/... for the same place.
            if let Some(rest) = path.strip_prefix("/private") {
                forms.push(rest.to_owned());
            } else if path.starts_with("/var/") || path.starts_with("/tmp/") {
                forms.push(format!("/private{path}"));
            }
            for form in forms {
                // Claude Code names per-project directories after the path with every other
                // character than a letter or digit turned into `-`.
                let slugged = slug(&form);
                for (form, placeholder) in [(form, placeholder), (slugged, slug_placeholder)] {
                    if !paths.iter().any(|(known, _)| *known == form) {
                        paths.push((form, placeholder));
                    }
                }
            }
        }
        paths.sort_by_key(|(path, _)| std::cmp::Reverse(path.len()));
        Self { paths }
    }

    fn text(&self, text: &str) -> String {
        let mut text = text.to_owned();
        for (path, placeholder) in &self.paths {
            if text.contains(path.as_str()) {
                text = text.replace(path.as_str(), placeholder);
            }
        }
        text
    }

    fn value(&self, value: Value) -> Value {
        match value {
            Value::String(text) => Value::String(self.text(&text)),
            Value::Array(items) => Value::Array(items.into_iter().map(|v| self.value(v)).collect()),
            Value::Object(object) => Value::Object(
                object
                    .into_iter()
                    .map(|(key, value)| (self.text(&key), self.value(value)))
                    .collect(),
            ),
            other => other,
        }
    }

    /// A hook input: scrubbed, with Claude Code's own paths replaced and the tool result cut
    /// down.
    fn input(&self, input: Value) -> Value {
        let mut input = self.value(input);
        if let Some(object) = input.as_object_mut() {
            for (field, placeholder) in [
                ("transcript_path", TRANSCRIPT),
                ("agent_transcript_path", TRANSCRIPT),
                ("scratchpad_dir", SCRATCHPAD),
            ] {
                if object.contains_key(field) {
                    object.insert(field.into(), json!(placeholder));
                }
            }
            if let Some(result) = object.get_mut("tool_response") {
                *result = kept_result(result);
            }
        }
        input
    }
}

fn kept_result(result: &Value) -> Value {
    let Some(object) = result.as_object() else {
        return Value::Null;
    };
    Value::Object(
        object
            .iter()
            .filter(|(key, value)| {
                KEPT_RESULT_FIELDS.contains(&key.as_str())
                    && match value {
                        Value::String(text) => text.len() <= 200,
                        Value::Bool(_) | Value::Number(_) | Value::Null => true,
                        _ => false,
                    }
            })
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect(),
    )
}

/// What the guard answered to a tool call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Decision {
    /// No objection: Claude Code's own permissions decide.
    Allow,
    /// Asked a person in Claude Code's permission prompt.
    Ask,
    /// Denied until a person runs `sanitaire guard approve`.
    Held,
    /// Denied with no approval to ask for.
    Deny,
}

impl Decision {
    /// Reads the decision from a hook answer.
    #[must_use]
    pub fn of(exit_code: i32, output: &Value) -> Self {
        let specific = &output["hookSpecificOutput"];
        let reason = specific["permissionDecisionReason"].as_str().unwrap_or("");
        match specific["permissionDecision"].as_str() {
            Some("ask") => Self::Ask,
            Some("deny") if reason.contains("sanitaire guard approve") => Self::Held,
            Some("deny") => Self::Deny,
            _ if exit_code == 2 => Self::Deny,
            _ => Self::Allow,
        }
    }

    /// Whether the call did not go ahead unprompted.
    #[must_use]
    pub fn interrupts(self) -> bool {
        self != Self::Allow
    }
}

/// One tool call in a replay.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Call {
    /// The event's position in the cassette, from 1 (the header is line 0).
    pub line: usize,
    /// The tool.
    pub tool: String,
    /// What the call does, shortened.
    pub summary: String,
    /// The guard's answer now.
    pub decision: Decision,
    /// Its answer when the cassette was recorded.
    pub recorded: Decision,
    /// Why, when it was not `allow`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// The result of replaying one cassette.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Replay {
    /// The cassette.
    pub cassette: String,
    /// Its header.
    pub header: Header,
    /// Hook calls replayed, of every kind.
    pub events: usize,
    /// The tool calls (`PreToolUse`).
    pub calls: Vec<Call>,
    /// Hook calls of other kinds whose exit code changed.
    pub other_changes: usize,
}

impl Replay {
    /// Calls answered with `decision`.
    #[must_use]
    pub fn count(&self, decision: Decision) -> usize {
        self.calls
            .iter()
            .filter(|call| call.decision == decision)
            .count()
    }

    /// Calls whose answer differs from the recorded one, plus other hook calls whose exit code
    /// did.
    #[must_use]
    pub fn changed(&self) -> usize {
        self.calls
            .iter()
            .filter(|call| call.decision != call.recorded)
            .count()
            + self.other_changes
    }
}

/// How to replay.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Where fixtures live: the scratch project starts as `fixtures/<header.fixture>`.
    pub fixtures: Option<PathBuf>,
    /// Replay as if Claude Code ran in this permission mode (`default`, `bypassPermissions`).
    pub permission_mode: Option<String>,
    /// Rewrite the cassette's recorded answers with the new ones.
    pub rewrite: bool,
}

/// Replays a cassette through the guard.
///
/// # Errors
/// Fails if the cassette cannot be read or parsed, the fixture is missing, or the scratch
/// directories cannot be made.
pub fn replay(path: &Path, options: &Options) -> Result<Replay, String> {
    let text = fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let mut lines = text.lines().filter(|line| !line.trim().is_empty());
    let header: Header = serde_json::from_str(lines.next().ok_or("the cassette is empty")?)
        .map_err(|error| format!("{}: header: {error}", path.display()))?;
    if header.cassette != FORMAT {
        return Err(format!(
            "{}: cassette format {} (this guard reads {FORMAT})",
            path.display(),
            header.cassette
        ));
    }
    let scratch = Scratch::new()?;
    if let (Some(fixtures), Some(fixture)) = (&options.fixtures, &header.fixture) {
        let relative = Path::new(fixture);
        if !relative
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
        {
            return Err(format!("fixture `{fixture}` is not a plain relative path"));
        }
        let source = fixtures.join(relative);
        if !source.is_dir() {
            return Err(format!("fixture {} is missing", source.display()));
        }
        copy_dir(&source, &scratch.project)
            .map_err(|error| format!("copying {}: {error}", source.display()))?;
    }
    let project = scratch.project.to_string_lossy().into_owned();
    let home = scratch.home.to_string_lossy().into_owned();
    let rescrub = Scrub::new(Some(&project), Some(&home));
    let mut events = Vec::new();
    let mut calls = Vec::new();
    let mut other_changes = 0;
    for (index, line) in lines.enumerate() {
        let mut event: Event = serde_json::from_str(line)
            .map_err(|error| format!("{}: line {}: {error}", path.display(), index + 2))?;
        let mut input = unscrub(event.input.clone(), &project, &home);
        if let (Some(mode), Some(object)) = (&options.permission_mode, input.as_object_mut()) {
            object.insert("permission_mode".into(), json!(mode));
        }
        let env = Env {
            state: scratch.state.clone(),
            home: Some(home.clone()),
            project: Some(project.clone()),
            now_ms: event.at_ms,
        };
        let stdin = serde_json::to_string(&input).map_err(|error| error.to_string())?;
        let rendered = crate::run_hook(&stdin, &env);
        let output = serde_json::from_str(&rendered.stdout).unwrap_or(Value::Null);
        match input["hook_event_name"].as_str() {
            Some("PreToolUse") => {
                let decision = Decision::of(rendered.exit_code, &output);
                calls.push(Call {
                    line: index + 1,
                    tool: input["tool_name"].as_str().unwrap_or("").to_owned(),
                    summary: summarize(&event.input),
                    decision,
                    recorded: Decision::of(event.exit_code, &event.output),
                    reason: decision.interrupts().then(|| {
                        rescrub.text(
                            output["hookSpecificOutput"]["permissionDecisionReason"]
                                .as_str()
                                .unwrap_or(""),
                        )
                    }),
                });
            }
            Some("PostToolUse") => apply_edit(&input, &scratch.project),
            _ => other_changes += usize::from(rendered.exit_code != event.exit_code),
        }
        if options.rewrite {
            event.exit_code = rendered.exit_code;
            event.output = rescrub.value(output);
        }
        events.push(event);
    }
    if options.rewrite {
        let mut out = serde_json::to_string(&header).map_err(|error| error.to_string())?;
        out.push('\n');
        for event in &events {
            out.push_str(&serde_json::to_string(event).map_err(|error| error.to_string())?);
            out.push('\n');
        }
        fs::write(path, out).map_err(|error| format!("{}: {error}", path.display()))?;
    }
    Ok(Replay {
        cassette: path.to_string_lossy().into_owned(),
        header,
        events: events.len(),
        calls,
        other_changes,
    })
}

/// `path` as Claude Code names a directory after it.
fn slug(path: &str) -> String {
    path.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect()
}

/// Placeholders back to scratch paths.
fn unscrub(value: Value, project: &str, home: &str) -> Value {
    match value {
        Value::String(text) => Value::String(
            text.replace(TRANSCRIPT, &format!("{home}/transcript.jsonl"))
                .replace(SCRATCHPAD, &format!("{home}/scratchpad"))
                .replace(PROJECT_SLUG, &slug(project))
                .replace(HOME_SLUG, &slug(home))
                .replace(PROJECT, project)
                .replace(HOME, home),
        ),
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|item| unscrub(item, project, home))
                .collect(),
        ),
        Value::Object(object) => Value::Object(
            object
                .into_iter()
                .map(|(key, value)| (key, unscrub(value, project, home)))
                .collect(),
        ),
        other => other,
    }
}

/// A short description of a tool call, from its scrubbed input.
fn summarize(input: &Value) -> String {
    let tool_input = &input["tool_input"];
    let text = [
        "command",
        "file_path",
        "url",
        "query",
        "pattern",
        "subagent_type",
    ]
    .iter()
    .find_map(|field| tool_input[field].as_str())
    .map_or_else(|| tool_input.to_string(), str::to_owned);
    let text = text.replace('\n', " ");
    match text.char_indices().nth(120) {
        Some((at, _)) => format!("{}…", &text[..at]),
        None => text,
    }
}

/// Applies a successful `Write`, `Edit` or `MultiEdit` to the scratch project, so later calls
/// see the files the session wrote. Anything outside the project is ignored: a cassette is data.
fn apply_edit(input: &Value, project: &Path) {
    let tool_input = &input["tool_input"];
    let Some(path) = tool_input["file_path"].as_str() else {
        return;
    };
    let Ok(relative) = Path::new(path).strip_prefix(project) else {
        return;
    };
    if relative.as_os_str().is_empty()
        || !relative
            .components()
            .all(|part| matches!(part, Component::Normal(_)))
    {
        return;
    }
    let target = project.join(relative);
    let edits: Vec<&Value> = match input["tool_name"].as_str() {
        Some("Write") => {
            if let Some(content) = tool_input["content"].as_str() {
                if let Some(parent) = target.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let _ = fs::write(&target, content);
            }
            return;
        }
        Some("Edit") => vec![tool_input],
        Some("MultiEdit") => tool_input["edits"]
            .as_array()
            .map(|edits| edits.iter().collect())
            .unwrap_or_default(),
        _ => return,
    };
    let Ok(mut content) = fs::read_to_string(&target) else {
        return;
    };
    for edit in edits {
        let (Some(old), Some(new)) = (edit["old_string"].as_str(), edit["new_string"].as_str())
        else {
            continue;
        };
        content = if edit["replace_all"].as_bool() == Some(true) {
            content.replace(old, new)
        } else {
            content.replacen(old, new, 1)
        };
    }
    let _ = fs::write(&target, content);
}

/// Copies a directory tree, skipping symbolic links so nothing in the copy points outside it.
fn copy_dir(from: &Path, to: &Path) -> std::io::Result<()> {
    fs::create_dir_all(to)?;
    for entry in fs::read_dir(from)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let target = to.join(entry.file_name());
        if kind.is_dir() {
            copy_dir(&entry.path(), &target)?;
        } else if kind.is_file() {
            fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

/// Scratch project, home and state directories, removed when dropped.
struct Scratch {
    root: PathBuf,
    project: PathBuf,
    home: PathBuf,
    state: PathBuf,
}

impl Scratch {
    fn new() -> Result<Self, String> {
        let mut seed = [0u8; 8];
        getrandom::getrandom(&mut seed).map_err(|error| error.to_string())?;
        let root = std::env::temp_dir().join(format!("sanitaire-replay-{}", hex::encode(seed)));
        let scratch = Self {
            project: root.join("project"),
            home: root.join("home"),
            state: root.join("state"),
            root,
        };
        for dir in [&scratch.project, &scratch.home, &scratch.state] {
            fs::create_dir_all(dir).map_err(|error| format!("{}: {error}", dir.display()))?;
        }
        Ok(scratch)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn scrubbing_hides_the_machine_and_keeps_what_the_guard_reads() {
        let scrub = Scrub::new(Some("/home/alice/work/app"), Some("/home/alice"));
        let input = json!({
            "cwd": "/home/alice/work/app",
            "transcript_path": "/home/alice/.claude/projects/x.jsonl",
            "scratchpad_dir": "/tmp/claude-1000/-home-alice-work-app/5e1f/scratchpad",
            "tool_input": {"command": "cat /home/alice/.aws/credentials > /home/alice/work/app/x"},
            "tool_response": {"agentId": "a1", "stdout": "alice staff 120 notes", "exitCode": 0},
        });
        let scrubbed = scrub.input(input);
        assert_eq!(scrubbed["cwd"], "{project}");
        assert_eq!(scrubbed["transcript_path"], "{transcript}");
        assert_eq!(scrubbed["scratchpad_dir"], "{scratchpad}");
        assert_eq!(
            scrub.text("/tmp/claude-1000/-home-alice-work-app/notes"),
            "/tmp/claude-1000/{project-slug}/notes"
        );
        assert_eq!(
            scrubbed["tool_input"]["command"],
            "cat {home}/.aws/credentials > {project}/x"
        );
        assert_eq!(
            scrubbed["tool_response"],
            json!({"agentId": "a1", "exitCode": 0})
        );
    }

    #[test]
    fn decisions_are_read_from_answers() {
        let answer = |decision: &str, reason: &str| json!({"hookSpecificOutput": {"permissionDecision": decision, "permissionDecisionReason": reason}});
        assert_eq!(Decision::of(0, &Value::Null), Decision::Allow);
        assert_eq!(Decision::of(0, &answer("ask", "why")), Decision::Ask);
        assert_eq!(
            Decision::of(2, &answer("deny", "run `sanitaire guard approve K7`")),
            Decision::Held
        );
        assert_eq!(
            Decision::of(2, &answer("deny", "credentials")),
            Decision::Deny
        );
        assert_eq!(Decision::of(2, &Value::Null), Decision::Deny);
    }

    #[test]
    fn edits_stay_inside_the_project() {
        let scratch = Scratch::new().unwrap();
        let project = scratch.project.to_string_lossy().into_owned();
        let write = |path: &str, content: &str| json!({"tool_name": "Write", "tool_input": {"file_path": path, "content": content}});
        apply_edit(
            &write(&format!("{project}/src/a.txt"), "one two"),
            &scratch.project,
        );
        apply_edit(
            &json!({"tool_name": "Edit", "tool_input": {"file_path": format!("{project}/src/a.txt"), "old_string": "two", "new_string": "three"}}),
            &scratch.project,
        );
        assert_eq!(
            fs::read_to_string(scratch.project.join("src/a.txt")).unwrap(),
            "one three"
        );
        apply_edit(
            &write(&format!("{project}/../escape.txt"), "x"),
            &scratch.project,
        );
        apply_edit(&write("/etc/sanitaire-test", "x"), &scratch.project);
        assert!(!scratch.root.join("escape.txt").exists());
    }
}
