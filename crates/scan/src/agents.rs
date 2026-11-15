//! Recognizing AI agents in workflow steps, and what they are allowed to run.

use std::sync::LazyLock;

use regex::Regex;

/// GitHub Actions that run an AI agent or model on repository content, by `uses:` prefix.
const ACTIONS: &[(&str, &str)] = &[
    ("anthropics/claude-code-action", "Claude Code"),
    ("anthropics/claude-code-base-action", "Claude Code"),
    ("openai/codex-action", "Codex"),
    ("google-github-actions/run-gemini-cli", "Gemini CLI"),
    ("actions/ai-inference", "GitHub Models"),
    ("qodo-ai/pr-agent", "PR-Agent"),
    ("codium-ai/pr-agent", "PR-Agent"),
    ("coderabbitai/ai-pr-reviewer", "CodeRabbit"),
];

#[allow(clippy::expect_used)]
static CLIS: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    [
        (
            r"(?m)(?:^|[\s;&|(])claude\s+(?:[^\n]*\s)?(?:-p|--print)\b",
            "Claude Code CLI",
        ),
        (r"(?m)(?:^|[\s;&|(])codex\s+(?:exec|e)\b", "Codex CLI"),
        (
            r"(?m)(?:^|[\s;&|(])gemini\s+(?:[^\n]*\s)?(?:-p|--prompt|--yolo)\b",
            "Gemini CLI",
        ),
        (r"(?m)(?:^|[\s;&|(])aider\s", "Aider"),
        (r"(?m)(?:^|[\s;&|(])opencode\s+run\b", "OpenCode"),
        (r"(?m)(?:^|[\s;&|(])cursor-agent\b", "Cursor agent"),
        (r"(?m)(?:^|[\s;&|(])goose\s+run\b", "Goose"),
    ]
    .into_iter()
    .map(|(pattern, name)| (Regex::new(pattern).expect("agent patterns are valid"), name))
    .collect()
});

/// The agent a `uses:` reference runs, if it is a known agent action.
#[must_use]
pub fn action_agent(uses: &str) -> Option<&'static str> {
    let action = uses.split('@').next().unwrap_or(uses).to_ascii_lowercase();
    ACTIONS
        .iter()
        .find(|(prefix, _)| action == *prefix || action.starts_with(&format!("{prefix}/")))
        .map(|(_, name)| *name)
}

/// The agent a `run:` script invokes, if it calls a known agent CLI non-interactively.
#[must_use]
pub fn cli_agent(script: &str) -> Option<&'static str> {
    CLIS.iter()
        .find(|(pattern, _)| pattern.is_match(script))
        .map(|(_, name)| *name)
}

/// How much of a shell an agent may use.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Shell {
    /// No shell tool is granted explicitly.
    None,
    /// Shell access limited to specific commands, e.g. `Bash(npm test)`.
    Limited(String),
    /// Any command, e.g. `Bash`, `--dangerously-skip-permissions` or `--yolo`.
    Unrestricted(String),
}

/// Flags and settings that remove every guard on what an agent may run.
const BYPASSES: &[&str] = &[
    "--dangerously-skip-permissions",
    "--dangerously-bypass-approvals-and-sandbox",
    "danger-full-access",
    "bypassPermissions",
    "--yolo",
    "approval-mode yolo",
    "approval-mode=yolo",
];

/// The first agent permission bypass that appears in `text`, if any.
#[must_use]
pub fn bypass_in(text: &str) -> Option<&'static str> {
    BYPASSES
        .iter()
        .find(|bypass| text.contains(**bypass))
        .copied()
}

/// Inputs of agent actions that configure which tools the agent may use.
const TOOL_INPUTS: &[&str] = &[
    "allowed_tools",
    "allowed-tools",
    "claude_args",
    "settings",
    "gemini_cli_args",
    "codex_args",
    "sandbox",
];

#[allow(clippy::expect_used)]
static BASH_TOOL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bBash(?:\(([^)]*)\))?").expect("valid pattern"));

#[allow(clippy::expect_used)]
static ALLOWED_TOOLS_FLAG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"--allowed-?[Tt]ools[= ]+([^\n]*)").expect("valid pattern"));

/// The shell access granted by an agent step's tool inputs (`with:` pairs) and command line.
#[must_use]
pub fn shell_access(inputs: &[(String, String)], script: Option<&str>) -> Shell {
    let mut texts: Vec<&str> = inputs
        .iter()
        .filter(|(key, _)| TOOL_INPUTS.contains(&key.as_str()))
        .map(|(_, value)| value.as_str())
        .collect();
    let mut flags = Vec::new();
    if let Some(script) = script {
        flags.extend(
            ALLOWED_TOOLS_FLAG
                .captures_iter(script)
                .filter_map(|captures| captures.get(1))
                .map(|tools| tools.as_str()),
        );
    }
    texts.extend(flags.iter().copied());

    let everything = inputs
        .iter()
        .map(|(_, value)| value.as_str())
        .chain(script)
        .collect::<Vec<_>>();
    if let Some(bypass) = BYPASSES
        .iter()
        .find(|bypass| everything.iter().any(|text| text.contains(**bypass)))
    {
        return Shell::Unrestricted(format!("`{bypass}`"));
    }
    let mut limited = None;
    for text in texts {
        for captures in BASH_TOOL.captures_iter(text) {
            match captures.get(1).map(|scope| scope.as_str().trim()) {
                None | Some("" | "*" | "*:*") => {
                    return Shell::Unrestricted(format!("`{}`", &captures[0]));
                }
                Some(_) => limited = Some(format!("`{}`", &captures[0])),
            }
        }
    }
    limited.map_or(Shell::None, Shell::Limited)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inputs(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect()
    }

    #[test]
    fn recognizes_agent_actions_and_clis() {
        assert_eq!(
            action_agent("anthropics/claude-code-action@v1"),
            Some("Claude Code")
        );
        assert_eq!(
            action_agent("Anthropics/Claude-Code-Action@abc123"),
            Some("Claude Code")
        );
        assert_eq!(action_agent("actions/checkout@v4"), None);
        assert_eq!(
            cli_agent("npx -y @anthropic-ai/claude-code\nclaude -p \"$PROMPT\""),
            Some("Claude Code CLI")
        );
        assert_eq!(
            cli_agent("codex exec --full-auto 'fix it'"),
            Some("Codex CLI")
        );
        assert_eq!(cli_agent("echo claude is great"), None);
    }

    #[test]
    fn classifies_shell_access() {
        assert_eq!(
            shell_access(&inputs(&[("allowed_tools", "Bash,Read,Write")]), None),
            Shell::Unrestricted("`Bash`".into())
        );
        assert_eq!(
            shell_access(&inputs(&[("allowed_tools", "Bash(npm test),Read")]), None),
            Shell::Limited("`Bash(npm test)`".into())
        );
        assert_eq!(
            shell_access(
                &inputs(&[("claude_args", "--dangerously-skip-permissions")]),
                None
            ),
            Shell::Unrestricted("`--dangerously-skip-permissions`".into())
        );
        assert_eq!(
            shell_access(&[], Some("claude -p \"$P\" --allowedTools \"Bash(*)\"")),
            Shell::Unrestricted("`Bash(*)`".into())
        );
        assert_eq!(
            shell_access(&inputs(&[("prompt", "use Bash to fix it")]), None),
            Shell::None
        );
    }
}
