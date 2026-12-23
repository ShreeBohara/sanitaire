//! Agent configuration in the workspace: rules SAN201 to SAN204.

use serde_json::Value;

use crate::{
    agents, follow,
    report::{Finding, Location, Severity},
    secrets,
};

/// A kind of agent configuration file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigKind {
    /// `.claude/settings.json` (shared) or `.claude/settings.local.json` (personal).
    ClaudeSettings {
        /// Whether this is the personal, `.local` file.
        local: bool,
    },
    /// An MCP server configuration (`.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, ...).
    Mcp,
    /// `package.json`, for scripts that launch agents.
    PackageJson,
}

/// The kind of a file, by its path relative to the scanned root.
#[must_use]
pub fn kind_of(path: &str) -> Option<ConfigKind> {
    let ends = |suffix: &str| path == suffix || path.ends_with(&format!("/{suffix}"));
    if ends(".claude/settings.local.json") {
        Some(ConfigKind::ClaudeSettings { local: true })
    } else if ends(".claude/settings.json") {
        Some(ConfigKind::ClaudeSettings { local: false })
    } else if [
        ".mcp.json",
        ".cursor/mcp.json",
        ".vscode/mcp.json",
        ".roo/mcp.json",
        ".gemini/settings.json",
    ]
    .iter()
    .any(|suffix| ends(suffix))
    {
        Some(ConfigKind::Mcp)
    } else if ends("package.json") {
        Some(ConfigKind::PackageJson)
    } else {
        None
    }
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
fn without_comments(text: &str) -> Vec<u8> {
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
    if kind != ConfigKind::PackageJson {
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
    let document = match parse_json(text) {
        Ok(document) => document,
        Err(message) => return (findings, Some(message)),
    };
    match kind {
        ConfigKind::ClaudeSettings { .. } => {
            claude_permissions(path, text, &document, &mut findings);
        }
        ConfigKind::Mcp => mcp_servers(path, text, &document, &mut findings),
        ConfigKind::PackageJson => package_scripts(path, text, &document, &mut findings),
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
        assert_eq!(kind_of("src/mcp.json"), None);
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
