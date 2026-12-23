//! Settings in the workspace: which files hold them, and the rules SAN201 to SAN204.

use serde_json::Value;

use crate::{
    agents, follow,
    report::{Finding, Location, Note, Severity},
    secrets,
};

/// A kind of settings file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigKind {
    /// `.claude/settings.json` (shared) or `.claude/settings.local.json` (personal).
    ClaudeSettings {
        /// Whether this is the personal, `.local` file.
        local: bool,
    },
    /// An MCP server configuration (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, ...).
    Mcp,
    /// `.gemini/settings.json`, which holds hooks and MCP servers.
    Gemini,
    /// `.cursor/hooks.json`.
    CursorHooks,
    /// Hooks of Grok Build in the terminal: `.grok/hooks/*.json`.
    GrokHooks,
    /// A rule for Cursor's agent: `.cursor/rules/**/*.mdc`.
    CursorRule,
    /// Hooks of GitHub Copilot: `.github/hooks/*.json`, `.github/copilot/settings.json` or
    /// `.github/copilot/settings.local.json`.
    Copilot {
        /// Whether this is the personal, `.local` file.
        local: bool,
    },
    /// `.vscode/tasks.json`.
    Tasks,
    /// `*.code-workspace`, which may hold tasks.
    Workspace,
    /// `devcontainer.json`, in one of its three places.
    DevContainer,
    /// `package.json`, for scripts that launch agents.
    PackageJson,
}

impl ConfigKind {
    /// Whether these are the settings of an agent, which agents read and which hold credentials
    /// for its servers.
    fn is_agents(self) -> bool {
        matches!(
            self,
            Self::ClaudeSettings { .. }
                | Self::Mcp
                | Self::Gemini
                | Self::CursorHooks
                | Self::GrokHooks
                | Self::Copilot { .. }
        )
    }
}

/// The settings files with a fixed name.
const FILES: &[(&str, ConfigKind)] = &[
    (
        "/.claude/settings.json",
        ConfigKind::ClaudeSettings { local: false },
    ),
    (
        "/.claude/settings.local.json",
        ConfigKind::ClaudeSettings { local: true },
    ),
    ("/.mcp.json", ConfigKind::Mcp),
    ("/.cursor/mcp.json", ConfigKind::Mcp),
    ("/.vscode/mcp.json", ConfigKind::Mcp),
    ("/.github/mcp.json", ConfigKind::Mcp),
    ("/.roo/mcp.json", ConfigKind::Mcp),
    ("/.gemini/settings.json", ConfigKind::Gemini),
    ("/.cursor/hooks.json", ConfigKind::CursorHooks),
    (
        "/.github/copilot/settings.json",
        ConfigKind::Copilot { local: false },
    ),
    (
        "/.github/copilot/settings.local.json",
        ConfigKind::Copilot { local: true },
    ),
    ("/.vscode/tasks.json", ConfigKind::Tasks),
    ("/.devcontainer.json", ConfigKind::DevContainer),
    ("/.devcontainer/devcontainer.json", ConfigKind::DevContainer),
    ("/package.json", ConfigKind::PackageJson),
];

/// Settings that can start a program when somebody opens the repository, but that this scan does
/// not read: the end of their path, and what happens with them. An end with a slash stands for
/// everything in a directory.
const NOT_READ: &[(&str, &str)] = &[
    (
        "/.codex/config.toml",
        "Codex starts the MCP servers in it once the folder is trusted",
    ),
    (
        "/.grok/config.toml",
        "Grok Build starts the MCP servers in it once the folder is trusted",
    ),
    (
        "/opencode.json",
        "OpenCode starts the MCP servers and plugins in it by itself",
    ),
    (
        "/opencode.jsonc",
        "OpenCode starts the MCP servers and plugins in it by itself",
    ),
    (
        "/.opencode/plugin/",
        "OpenCode runs the plugins in it by itself",
    ),
    (
        "/.opencode/plugins/",
        "OpenCode runs the plugins in it by itself",
    ),
    (
        "/.idea/startup.xml",
        "JetBrains IDEs start the run configurations in it once the project is trusted",
    ),
];

/// Directories that hold settings of the directory they are in.
const DIRECTORIES: &[&str] = &[
    ".claude",
    ".codex",
    ".cursor",
    ".devcontainer",
    ".gemini",
    ".github",
    ".grok",
    ".idea",
    ".opencode",
    ".roo",
    ".vscode",
];

/// The kind of a file, by its path relative to the scanned root. Case does not count, as macOS and
/// Windows open `.VSCODE/tasks.json` too.
#[must_use]
pub fn kind_of(path: &str) -> Option<ConfigKind> {
    let path = format!("/{}", path.to_ascii_lowercase());
    if let Some((_, kind)) = FILES.iter().find(|(name, _)| path.ends_with(name)) {
        return Some(*kind);
    }
    let (directory, name) = path.rsplit_once('/')?;
    let (above, _) = directory.rsplit_once('/').unwrap_or_default();
    if name.ends_with(".code-workspace") {
        Some(ConfigKind::Workspace)
    } else if name == "devcontainer.json" && above.ends_with("/.devcontainer") {
        Some(ConfigKind::DevContainer)
    } else if name.ends_with(".json") && directory.ends_with("/.github/hooks") {
        Some(ConfigKind::Copilot { local: false })
    } else if name.ends_with(".json") && directory.ends_with("/.grok/hooks") {
        Some(ConfigKind::GrokHooks)
    } else if name.ends_with(".mdc") && path.contains("/.cursor/rules/") {
        Some(ConfigKind::CursorRule)
    } else {
        None
    }
}

/// What happens with the file at `path`, if this scan does not read it although it can start a
/// program. Also gives the length of the part of `path` that this is about: all of it, or a
/// directory.
fn not_read(path: &str) -> Option<(usize, &'static str)> {
    let path = format!("/{}", path.to_ascii_lowercase());
    NOT_READ.iter().find_map(|(place, what)| {
        let end = if place.ends_with('/') {
            path.find(place)? + place.len()
        } else {
            path.ends_with(place).then_some(path.len())?
        };
        Some((end - 1, *what))
    })
}

/// One note for each file or directory among `files` that this scan does not read although it can
/// start a program when somebody opens the repository.
#[must_use]
pub fn unread(files: impl Iterator<Item = String>) -> Vec<Note> {
    let mut found = files
        .filter_map(|file| not_read(&file).map(|(end, what)| (file, end, what)))
        .collect::<Vec<_>>();
    found.sort();
    found.dedup_by_key(|(file, end, _)| file[..*end].to_owned());
    let notes = found.into_iter().map(|(file, end, what)| {
        let place = if end == file.len() {
            "file"
        } else {
            "directory"
        };
        Note {
            location: Location {
                file,
                line: 1,
                column: 1,
            },
            message: format!("This scan does not read this {place}. {what}"),
        }
    });
    notes.collect()
}

/// Whether the file at `path` holds settings that this scan reads, or has a note for.
#[must_use]
pub fn is_settings(path: &str) -> bool {
    kind_of(path).is_some() || not_read(path).is_some()
}

/// Whether the directory at `path` may hold a file with settings.
#[must_use]
pub fn may_hold_settings(path: &str) -> bool {
    let path = format!("/{}/", path.to_ascii_lowercase());
    DIRECTORIES
        .iter()
        .any(|name| path.ends_with(&format!("/{name}/")))
        || ["/.github/hooks/", "/.github/copilot/", "/.grok/hooks/"]
            .iter()
            .any(|place| path.ends_with(place))
        || [
            "/.cursor/rules/",
            "/.opencode/plugin/",
            "/.opencode/plugins/",
        ]
        .iter()
        .any(|place| path.contains(place))
        || path
            .rsplit_once("/.devcontainer/")
            .is_some_and(|(_, below)| below.matches('/').count() == 1)
}

/// The directory that the settings file at `path` is for: the one with `.claude` or `.vscode`.
#[must_use]
pub fn project(path: &str) -> String {
    let mut parts = path.split('/').collect::<Vec<_>>();
    parts.pop();
    let own = parts
        .iter()
        .rposition(|part| DIRECTORIES.contains(&part.to_ascii_lowercase().as_str()));
    parts.truncate(own.unwrap_or(parts.len()));
    parts.join("/")
}

fn locate(path: &str, text: &str, offset: usize) -> Location {
    let before = &text[..offset.min(text.len())];
    let line = before.matches('\n').count() + 1;
    let column = before
        .rfind('\n')
        .map_or(before.len(), |newline| before.len() - newline - 1)
        + 1;
    Location {
        file: path.to_owned(),
        line,
        column,
    }
}

fn locate_needle(path: &str, text: &str, needle: &str) -> Location {
    locate(path, text, text.find(needle).unwrap_or(0))
}

/// Parses JSON as the tools that own these files do: with a byte order mark, comments and trailing
/// commas allowed. Positions in the text stay the same, also in error messages.
///
/// # Errors
/// Returns the parser's message if the text is not JSON even so.
pub fn parse_json(text: &str) -> Result<Value, String> {
    let strict = text.strip_prefix('\u{feff}').unwrap_or(text);
    serde_json::from_str(strict)
        .or_else(|_| serde_json::from_slice(&without_comments(strict)))
        .map_err(|error| error.to_string())
}

/// `text` with comments and trailing commas replaced by spaces.
pub(crate) fn without_comments(text: &str) -> Vec<u8> {
    let mut out = text.as_bytes().to_vec();
    // The last comma outside a string with only blanks and comments after it so far.
    let mut comma = None;
    let mut at = 0;
    while at < out.len() {
        match out[at] {
            b'"' => {
                comma = None;
                at += 1;
                while at < out.len() && out[at] != b'"' {
                    at += if out[at] == b'\\' { 2 } else { 1 };
                }
            }
            b'/' if out.get(at + 1) == Some(&b'/') => {
                while at < out.len() && out[at] != b'\n' {
                    out[at] = b' ';
                    at += 1;
                }
            }
            b'/' if out.get(at + 1) == Some(&b'*') => {
                let end = text.as_bytes()[at + 2..]
                    .windows(2)
                    .position(|pair| pair == b"*/")
                    .map_or(out.len(), |length| at + 2 + length + 2);
                for byte in &mut out[at..end] {
                    if *byte != b'\n' {
                        *byte = b' ';
                    }
                }
                at = end;
                continue;
            }
            b',' => comma = Some(at),
            b'}' | b']' => {
                if let Some(comma) = comma.take() {
                    out[comma] = b' ';
                }
            }
            byte if byte.is_ascii_whitespace() => {}
            _ => comma = None,
        }
        at += 1;
    }
    out
}

/// Applies the configuration rules to one file. `tracked` says whether the file is under version
/// control. Also returns the parser's message if the file is not JSON; what the text alone shows
/// (credentials, a committed personal file) is found all the same.
pub fn analyze(
    path: &str,
    text: &str,
    kind: ConfigKind,
    tracked: impl FnOnce() -> bool,
) -> (Vec<Finding>, Option<String>) {
    let mut findings = Vec::new();
    if kind.is_agents() {
        for secret in secrets::find(text) {
            findings.push(Finding::new(
                "SAN202",
                format!(
                    "{} ({}) in plaintext{}.",
                    secret.kind,
                    secret.redacted,
                    if kind == (ConfigKind::ClaudeSettings { local: true }) {
                        ", probably saved by \"don't ask again\""
                    } else {
                        ""
                    }
                ),
                locate(path, text, secret.offset),
                Vec::new(),
            ));
        }
    }
    if kind == (ConfigKind::ClaudeSettings { local: true }) && tracked() {
        findings.push(Finding::new(
            "SAN201",
            "Claude Code's personal settings file is under version control; every command \
             approved with \"don't ask again\" lands in it verbatim."
                .to_owned(),
            locate(path, text, 0),
            Vec::new(),
        ));
    }
    if kind == ConfigKind::CursorRule {
        return (findings, None);
    }
    let document = match parse_json(text) {
        Ok(document) => document,
        Err(message) => return (findings, Some(message)),
    };
    match kind {
        ConfigKind::ClaudeSettings { .. } => {
            claude_permissions(path, text, &document, &mut findings);
        }
        ConfigKind::Mcp | ConfigKind::Gemini => {
            mcp_servers(path, text, &document, &mut findings);
        }
        ConfigKind::PackageJson => package_scripts(path, text, &document, &mut findings),
        _ => {}
    }
    (findings, None)
}

fn claude_permissions(path: &str, text: &str, document: &Value, findings: &mut Vec<Finding>) {
    let permissions = &document["permissions"];
    if permissions["defaultMode"].as_str() == Some("bypassPermissions") {
        findings.push(Finding::new(
            "SAN203",
            "`defaultMode` is `bypassPermissions`: Claude Code runs every tool call without asking."
                .to_owned(),
            locate_needle(path, text, "bypassPermissions"),
            Vec::new(),
        ));
    }
    for entry in permissions["allow"].as_array().into_iter().flatten() {
        if let Some(rule) = entry.as_str()
            && matches!(rule.trim(), "Bash" | "Bash(*)" | "Bash(*:*)")
        {
            findings.push(Finding::new(
                "SAN203",
                format!("`{rule}` is always allowed: Claude Code may run any shell command without asking."),
                locate_needle(path, text, &format!("\"{rule}\"")),
                Vec::new(),
            ));
        }
    }
}

fn mcp_servers(path: &str, text: &str, document: &Value, findings: &mut Vec<Finding>) {
    let servers = document
        .get("mcpServers")
        .or_else(|| document.get("servers"))
        .and_then(Value::as_object);
    for (name, server) in servers.into_iter().flatten() {
        let command = server["command"].as_str().unwrap_or_default();
        let args = server["args"]
            .as_array()
            .map(|args| args.iter().filter_map(Value::as_str).collect::<Vec<_>>())
            .unwrap_or_default();
        if let Some(problem) = unpinned(command, &args) {
            findings.push(Finding::new(
                "SAN204",
                format!("MCP server `{name}` {problem}."),
                locate_needle(path, text, &format!("\"{name}\"")),
                Vec::new(),
            ));
        }
    }
}

/// Why a launch command runs an unpinned package or image, if it does.
fn unpinned(command: &str, args: &[&str]) -> Option<String> {
    let program = command.rsplit('/').next().unwrap_or(command);
    let rest: Vec<&str> = match program {
        "npx" | "bunx" | "uvx" => args.to_vec(),
        "pnpm" | "yarn" | "bun" => args
            .iter()
            .skip_while(|arg| !matches!(**arg, "dlx" | "x"))
            .skip(1)
            .copied()
            .collect(),
        "pipx" => args
            .iter()
            .skip_while(|arg| **arg != "run")
            .skip(1)
            .copied()
            .collect(),
        "docker" | "podman" => return unpinned_image(args),
        _ => return None,
    };
    let package = rest.iter().find(|arg| !arg.starts_with('-'))?;
    let version = if program == "uvx" || program == "pipx" {
        package
            .split_once("==")
            .map(|(_, version)| version)
            .or_else(|| package.rsplit_once('@').map(|(_, version)| version))
    } else {
        // `@scope/name@version` or `name@version`; a leading `@` starts a scope, not a version.
        package
            .get(1..)
            .and_then(|tail| tail.rsplit_once('@'))
            .map(|(_, version)| version)
    };
    // Package arguments can be URLs with credentials in them; never print one unmasked.
    let shown = secrets::mask(package);
    match version {
        Some(version) if is_exact(version) => None,
        Some(version) => Some(format!(
            "runs `{shown}` at the moving version `{}`",
            secrets::mask(version)
        )),
        None => Some(format!("runs `{shown}` without a pinned version")),
    }
}

fn is_exact(version: &str) -> bool {
    let core = version.split(['-', '+']).next().unwrap_or(version);
    let parts = core.split('.').collect::<Vec<_>>();
    parts.len() == 3
        && parts
            .iter()
            .all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()))
}

fn unpinned_image(args: &[&str]) -> Option<String> {
    const VALUE_FLAGS: &[&str] = &[
        "-e",
        "--env",
        "-v",
        "--volume",
        "-p",
        "--publish",
        "--name",
        "--network",
        "-w",
        "--workdir",
        "--env-file",
        "-u",
        "--user",
        "--entrypoint",
        "--mount",
        "--platform",
    ];
    let mut skip = false;
    for arg in args.iter().skip_while(|arg| **arg != "run").skip(1) {
        if skip {
            skip = false;
            continue;
        }
        if VALUE_FLAGS.contains(arg) {
            skip = true;
            continue;
        }
        if arg.starts_with('-') {
            continue;
        }
        if arg.contains("@sha256:") {
            return None;
        }
        let name = arg.rsplit('/').next().unwrap_or(arg);
        let shown = secrets::mask(arg);
        return match name.split_once(':') {
            Some((_, "latest")) => Some(format!("runs image `{shown}` at the moving tag `latest`")),
            Some(_) => None,
            None => Some(format!("runs image `{shown}` without a tag or digest")),
        };
    }
    None
}

fn package_scripts(path: &str, text: &str, document: &Value, findings: &mut Vec<Finding>) {
    for (name, script) in document["scripts"].as_object().into_iter().flatten() {
        let Some(script) = script.as_str() else {
            continue;
        };
        let Some(bypass) = agents::bypass_in(script) else {
            continue;
        };
        if follow::agent_in(script).is_none() && !bypass.starts_with("--dangerously") {
            continue;
        }
        findings.push(
            Finding::new(
                "SAN203",
                format!("Script `{name}` runs an agent with `{bypass}`."),
                locate_needle(path, text, &format!("\"{name}\"")),
                Vec::new(),
            )
            .with_severity(Severity::Medium),
        );
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn recognizes_config_files() {
        assert_eq!(
            kind_of(".claude/settings.local.json"),
            Some(ConfigKind::ClaudeSettings { local: true })
        );
        assert_eq!(kind_of("apps/web/.mcp.json"), Some(ConfigKind::Mcp));
        assert_eq!(kind_of(".VSCode/Tasks.json"), Some(ConfigKind::Tasks));
        assert_eq!(kind_of("a.code-workspace"), Some(ConfigKind::Workspace));
        for (path, kind) in [
            (
                ".devcontainer/api/devcontainer.json",
                ConfigKind::DevContainer,
            ),
            (
                ".github/hooks/any.json",
                ConfigKind::Copilot { local: false },
            ),
            (".cursor/rules/a/b.mdc", ConfigKind::CursorRule),
        ] {
            assert_eq!(kind_of(path), Some(kind), "{path}");
            let (directory, _) = path.rsplit_once('/').unwrap();
            assert!(may_hold_settings(directory), "{directory}");
        }
        for path in [
            "src/mcp.json",
            "x.claude/settings.json",
            ".devcontainer/a/b/devcontainer.json",
            ".github/hooks/a/b.json",
            "docs/rules/b.mdc",
        ] {
            assert_eq!(kind_of(path), None, "{path}");
        }
        for path in [
            "src",
            ".claude/projects",
            ".devcontainer/a/b",
            ".github/workflows",
        ] {
            assert!(!may_hold_settings(path), "{path}");
        }
    }

    #[test]
    fn settings_are_for_the_directory_around_them() {
        for (path, directory) in [
            (".claude/settings.json", ""),
            ("a/b/.mcp.json", "a/b"),
            ("a/.devcontainer/b/devcontainer.json", "a"),
            (".github/hooks/b.json", ""),
            ("a/.Cursor/rules/b/c.mdc", "a"),
            ("a/b.code-workspace", "a"),
        ] {
            assert_eq!(project(path), directory, "{path}");
        }
    }

    #[test]
    fn spots_unpinned_servers() {
        assert!(unpinned("npx", &["-y", "@modelcontextprotocol/server-github"]).is_some());
        assert!(unpinned("npx", &["-y", "@modelcontextprotocol/server-github@latest"]).is_some());
        assert!(
            unpinned(
                "npx",
                &["-y", "@modelcontextprotocol/server-github@2025.4.8"]
            )
            .is_none()
        );
        assert!(unpinned("uvx", &["mcp-server-git==0.6.2"]).is_none());
        assert!(unpinned("uvx", &["mcp-server-git"]).is_some());
        assert!(
            unpinned(
                "docker",
                &[
                    "run",
                    "-i",
                    "--rm",
                    "-e",
                    "TOKEN",
                    "ghcr.io/github/github-mcp-server"
                ]
            )
            .is_some()
        );
        assert!(
            unpinned(
                "docker",
                &["run", "ghcr.io/github/github-mcp-server:v1.2.0"]
            )
            .is_none()
        );
        assert!(unpinned("node", &["server.js"]).is_none());
    }

    #[test]
    fn never_prints_credentials_from_package_references() {
        let token = format!("ghp_{}", "c".repeat(36));
        let reference = format!("git+https://deploy:{token}@github.com/org/mcp-tool.git");
        let message = unpinned("uvx", &[reference.as_str()]).unwrap();
        assert!(!message.contains(&token), "{message}");
        assert!(!message.contains("deploy:"), "{message}");
        let image = format!("registry.example.com/team/mcp:{token}x");
        assert!(unpinned("docker", &["run", image.as_str()]).is_none());
        let untagged = format!("https://user:{token}@registry.example.com/mcp");
        let message = unpinned("docker", &["run", untagged.as_str()]).unwrap();
        assert!(!message.contains(&token), "{message}");
    }

    #[test]
    fn reads_json_with_comments_and_trailing_commas() {
        let text = "\u{feff}{ // one\n  \"a\": \"x // y, /* z */\", /* two\n */\n  \"b\": [1, 2, /* , */ ],\n}\n";
        assert_eq!(
            parse_json(text).unwrap(),
            serde_json::json!({"a": "x // y, /* z */", "b": [1, 2]})
        );
        for broken in ["{\"a\": 1", "{\"a\": \"", "/*", "/", "{,}x", "\"\\"] {
            assert!(parse_json(broken).is_err(), "{broken}");
        }
    }

    #[test]
    fn locates_findings_by_line_and_column() {
        let text =
            "{\n  \"a\": 1,\n  \"permissions\": {\"defaultMode\": \"bypassPermissions\"}\n}\n";
        let (findings, error) = analyze(
            ".claude/settings.json",
            text,
            ConfigKind::ClaudeSettings { local: false },
            || true,
        );
        assert_eq!(error, None);
        assert_eq!(findings[0].rule, "SAN203");
        assert_eq!(
            (findings[0].location.line, findings[0].location.column),
            (3, 35)
        );
    }
}
