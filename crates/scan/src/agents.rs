//! Recognizing AI agents, by the action or the command that starts them, and what they are allowed
//! to run.

use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

use crate::shell;

/// GitHub Actions that run an AI agent or model on repository content, by `uses:` prefix.
const ACTIONS: &[(&str, &str)] = &[
    ("anthropics/claude-code-action", "Claude Code"),
    ("anthropics/claude-code-base-action", "Claude Code"),
    ("openai/codex-action", "Codex"),
    ("google-github-actions/run-gemini-cli", "Gemini CLI"),
    ("google-gemini/gemini-cli-action", "Gemini CLI"),
    ("actions/ai-inference", "GitHub Models"),
    ("qodo-ai/pr-agent", "PR-Agent"),
    ("codium-ai/pr-agent", "PR-Agent"),
    ("the-pr-agent/pr-agent", "PR-Agent"),
    ("coderabbitai/ai-pr-reviewer", "CodeRabbit"),
    ("sst/opencode/github", "OpenCode"),
    ("anomalyco/opencode/github", "OpenCode"),
    ("augmentcode/augment-agent", "Augment"),
    ("factory-ai/droid-action", "Droid"),
];

/// Repository names distinctive enough to recognize a fork or a vendored copy of an agent action.
const ACTION_NAMES: &[(&str, &str)] = &[
    ("claude-code-action", "Claude Code"),
    ("claude-code-base-action", "Claude Code"),
    ("codex-action", "Codex"),
    ("run-gemini-cli", "Gemini CLI"),
    ("pr-agent", "PR-Agent"),
];

/// The agent a `uses:` reference runs, if it is a known agent action or a copy of one.
#[must_use]
pub fn action_agent(uses: &str) -> Option<&'static str> {
    let action = uses.split('@').next().unwrap_or(uses).to_ascii_lowercase();
    let action = action.trim_end_matches('/');
    let name = action.rsplit('/').next().unwrap_or(action);
    ACTIONS
        .iter()
        .find(|(prefix, _)| action == *prefix || action.starts_with(&format!("{prefix}/")))
        .or_else(|| ACTION_NAMES.iter().find(|(known, _)| name == *known))
        .map(|(_, agent)| *agent)
}

/// A command-line agent.
#[derive(Debug, PartialEq, Eq)]
pub struct Cli {
    /// What reports call it.
    pub name: &'static str,
    /// Program names that are the agent whatever follows, except for `management`.
    programs: &'static [&'static str],
    /// Program names other tools share: the agent only when a `headless` word follows.
    shared_programs: &'static [&'static str],
    /// Packages, images' and repositories' names that start it through a package runner.
    packages: &'static [&'static str],
    /// Libraries that start it from a program.
    libraries: &'static [&'static str],
    /// Flags and subcommands that only an unattended run uses.
    headless: &'static [&'static str],
    /// First arguments that manage the tool instead of running the agent.
    management: &'static [&'static str],
    /// Flags specific to this agent that let it run any command.
    bypasses: &'static [&'static str],
    /// Why it may run any command with no flag at all, if it may.
    open_by_default: Option<&'static str>,
}

/// Arguments that only print something about a program.
pub(crate) const HELP: &[&str] = &["--version", "--help", "-h", "-v", "-V", "help", "version"];

/// Agents started from the command line.
static CLIS: &[Cli] = &[
    Cli {
        name: "Claude Code CLI",
        programs: &["claude", "claude-code"],
        shared_programs: &[],
        packages: &["@anthropic-ai/claude-code"],
        libraries: &[
            "claude_agent_sdk",
            "claude_code_sdk",
            "@anthropic-ai/claude-agent-sdk",
            "@anthropic-ai/claude-code",
        ],
        headless: &[
            "-p",
            "--print",
            "--output-format",
            "--allowedTools",
            "--allowed-tools",
            "--permission-mode",
        ],
        management: &[
            "mcp",
            "config",
            "update",
            "upgrade",
            "doctor",
            "install",
            "setup-token",
            "auth",
            "plugin",
            "plugins",
            "migrate-installer",
        ],
        bypasses: &[],
        open_by_default: None,
    },
    Cli {
        name: "Codex CLI",
        programs: &["codex"],
        shared_programs: &[],
        packages: &["@openai/codex"],
        libraries: &["@openai/codex-sdk", "openai_codex"],
        headless: &["exec", "e", "review", "--full-auto"],
        management: &[
            "login",
            "logout",
            "mcp",
            "completion",
            "features",
            "update",
            "apply",
            "debug",
        ],
        bypasses: &[],
        open_by_default: None,
    },
    Cli {
        name: "Gemini CLI",
        programs: &["gemini", "gemini-cli"],
        shared_programs: &[],
        packages: &["@google/gemini-cli", "google-gemini/gemini-cli"],
        libraries: &["@google/gemini-cli-core"],
        headless: &["-p", "--prompt", "-y", "--approval-mode"],
        management: &["mcp", "extensions", "extension", "skills", "hooks"],
        bypasses: &["-y"],
        open_by_default: None,
    },
    Cli {
        name: "Copilot CLI",
        programs: &["copilot"],
        shared_programs: &[],
        packages: &["@github/copilot"],
        libraries: &["@github/copilot-sdk"],
        headless: &["-p", "--prompt", "--allow-tool"],
        management: &[
            "login", "logout", "update", "plugin", "init",
            // AWS Copilot, which deploys containers, has the same name.
            "app", "deploy", "env", "job", "pipeline", "run", "secret", "storage", "svc", "task",
        ],
        bypasses: &["--allow-all-tools", "--allow-all"],
        open_by_default: None,
    },
    Cli {
        name: "Aider",
        programs: &["aider"],
        shared_programs: &[],
        packages: &["aider-chat", "aider-ai/aider"],
        libraries: &["aider.coders"],
        headless: &[
            "--message",
            "-m",
            "--message-file",
            "-f",
            "--yes",
            "--yes-always",
        ],
        management: &[],
        bypasses: &[],
        open_by_default: None,
    },
    Cli {
        name: "OpenCode",
        programs: &[],
        shared_programs: &["opencode"],
        packages: &["opencode-ai"],
        libraries: &["@opencode-ai/sdk"],
        headless: &["run"],
        management: &["auth", "models", "upgrade"],
        bypasses: &[],
        open_by_default: Some("`opencode run`, which allows every command by default"),
    },
    Cli {
        name: "Cursor agent",
        programs: &["cursor-agent"],
        shared_programs: &["agent"],
        packages: &[],
        libraries: &[],
        headless: &["-p", "--print"],
        management: &["login", "logout", "status", "update", "mcp"],
        bypasses: &["-f", "--force"],
        open_by_default: None,
    },
    Cli {
        name: "Goose",
        programs: &[],
        shared_programs: &["goose"],
        packages: &[],
        libraries: &[],
        headless: &["run"],
        management: &["configure", "update"],
        bypasses: &[],
        open_by_default: Some("`goose run`, which allows every command by default"),
    },
    Cli {
        name: "Amp",
        programs: &[],
        shared_programs: &["amp"],
        packages: &["@sourcegraph/amp"],
        libraries: &["@sourcegraph/amp-sdk"],
        headless: &["-x", "--execute"],
        management: &["login", "logout", "update"],
        bypasses: &["--dangerously-allow-all"],
        open_by_default: None,
    },
    Cli {
        name: "Qwen Code",
        programs: &[],
        shared_programs: &["qwen"],
        packages: &["@qwen-code/qwen-code"],
        libraries: &[],
        headless: &["-p", "--prompt", "-y"],
        management: &["mcp", "extensions"],
        bypasses: &["-y"],
        open_by_default: None,
    },
    Cli {
        name: "Droid",
        programs: &[],
        shared_programs: &["droid"],
        packages: &[],
        libraries: &[],
        headless: &["exec"],
        management: &["update"],
        bypasses: &["--skip-permissions-unsafe"],
        open_by_default: None,
    },
    Cli {
        name: "Auggie",
        programs: &["auggie"],
        shared_programs: &[],
        packages: &["@augmentcode/auggie"],
        libraries: &[],
        headless: &["-p", "--print"],
        management: &["login", "logout", "upgrade"],
        bypasses: &[],
        open_by_default: None,
    },
    Cli {
        name: "Kiro CLI",
        programs: &[],
        shared_programs: &["kiro-cli", "q"],
        packages: &[],
        libraries: &[],
        headless: &["--no-interactive"],
        management: &["login", "logout"],
        bypasses: &["--trust-all-tools"],
        open_by_default: None,
    },
    Cli {
        name: "Cline",
        programs: &[],
        shared_programs: &["cline"],
        packages: &[],
        libraries: &[],
        headless: &["-y", "task"],
        management: &["auth"],
        bypasses: &["-y"],
        open_by_default: None,
    },
    Cli {
        name: "Crush",
        programs: &[],
        shared_programs: &["crush"],
        packages: &["@charmland/crush"],
        libraries: &[],
        headless: &["run"],
        management: &["login", "update-providers"],
        bypasses: &["-y"],
        open_by_default: None,
    },
    Cli {
        name: "Continue CLI",
        programs: &[],
        shared_programs: &["cn"],
        packages: &["@continuedev/cli"],
        libraries: &[],
        headless: &["-p", "--print"],
        management: &["login", "logout"],
        bypasses: &["--auto"],
        open_by_default: None,
    },
    Cli {
        name: "OpenHands",
        programs: &[],
        shared_programs: &["openhands"],
        packages: &[],
        libraries: &["openhands.sdk"],
        headless: &["--headless"],
        management: &["login"],
        // Headless runs approve everything.
        bypasses: &["--headless"],
        open_by_default: None,
    },
    Cli {
        name: "Mistral Vibe",
        programs: &[],
        shared_programs: &["vibe"],
        packages: &["mistral-vibe"],
        libraries: &[],
        headless: &["-p", "--prompt"],
        management: &[],
        bypasses: &["--auto-approve"],
        open_by_default: None,
    },
];

/// The file name of a program, without its directory or a Windows extension.
#[must_use]
pub fn program_name(word: &str) -> &str {
    let name = word.rsplit(['/', '\\']).next().unwrap_or(word);
    [".exe", ".cmd", ".ps1"]
        .iter()
        .find_map(|extension| name.strip_suffix(extension))
        .unwrap_or(name)
}

/// A package reference without its version: `@scope/name@1.2` and `name==1.2` become the name.
fn package_name(word: &str) -> String {
    let lower = word.to_ascii_lowercase();
    let lower = lower.strip_prefix("npm:").unwrap_or(&lower);
    let end = lower
        .char_indices()
        .skip(1)
        .find(|(_, c)| matches!(c, '@' | '=' | '[' | '>' | '<' | '~' | '#'))
        .map_or(lower.len(), |(at, _)| at);
    lower[..end].trim_end_matches(".git").to_owned()
}

impl Cli {
    /// Whether `args` hold a flag or subcommand that only an unattended run uses.
    fn is_headless(&self, args: &[String]) -> bool {
        args.iter().enumerate().any(|(at, arg)| {
            let flag = arg.split('=').next().unwrap_or(arg);
            // `agent -p 8080` names a port, and `agent` may be any program.
            let port = |word: &String| {
                word.contains(|c: char| c.is_ascii_digit())
                    && word.chars().all(|c| c.is_ascii_digit() || ".:".contains(c))
            };
            if flag == "-p"
                && !self.shared_programs.is_empty()
                && args.get(at + 1).is_some_and(port)
            {
                return false;
            }
            self.headless.contains(&flag)
                || self.bypasses.contains(&flag)
                || (flag.starts_with("--") && BYPASSES.contains(&flag))
                // Short flags can share a dash: `-cp`.
                || (self.headless.contains(&"-p")
                    && flag.len() <= 4
                    && flag.starts_with('-')
                    && flag.ends_with('p')
                    && flag[1..].chars().all(|c| c.is_ascii_lowercase()))
        })
    }

    fn manages(&self, args: &[String]) -> bool {
        args.first()
            .is_some_and(|first| self.management.contains(&first.as_str()))
            || (args.len() == 1 && HELP.contains(&args[0].as_str()))
    }
}

/// The agent that `word` names, as a program or a package.
pub(crate) fn named(word: &str) -> Option<(&'static Cli, bool)> {
    let program = program_name(word);
    let package = package_name(word);
    // `nixpkgs#claude-code`
    let flake = word.split_once('#').map(|(_, name)| name);
    CLIS.iter().find_map(|cli| {
        let known = cli.programs.contains(&program)
            || flake.is_some_and(|name| cli.programs.contains(&name))
            || cli.packages.iter().any(|known| {
                package == *known
                    // `github:owner/repo`, `git+https://github.com/owner/repo`, and the package's
                    // own files (`node_modules/@scope/name/cli.js`).
                    || package.ends_with(&format!("/{known}"))
                    || package.ends_with(&format!(":{known}"))
                    || (known.contains('/') && package.contains(&format!("{known}/")))
                    || (known.contains('/') && word.contains(&format!("node_modules/{known}/")))
            });
        (known || cli.shared_programs.contains(&program)).then_some((cli, known))
    })
}

/// The agent a command starts, given its program and arguments. In CI there is no terminal, so
/// any run that does not manage the tool is unattended, with or without a flag that says so.
#[must_use]
pub fn started_by(words: &[String]) -> Option<&'static Cli> {
    let (program, args) = words.split_first()?;
    let (cli, known) = named(program)?;
    (!cli.manages(args) && (known || cli.is_headless(args))).then_some(cli)
}

/// The agent some later word of a command starts, for programs that run another one in ways this
/// scanner does not know. It takes an unattended flag as evidence. Returns where its name is.
#[must_use]
pub fn started_within(words: &[String]) -> Option<(&'static Cli, usize)> {
    let agents = words.iter().enumerate().skip(1);
    let mut agents = agents.filter_map(|(at, word)| Some((named(word)?.0, at)));
    // Each looks through all the words after it, so a hostile command gets no more.
    let first = agents.by_ref().take(100).find(|(cli, at)| {
        let args = &words[at + 1..];
        !cli.manages(args) && cli.is_headless(args)
    });
    first.or_else(|| agents.next())
}

/// Lines that start an unattended agent wherever they stand, by the agent's name. They know
/// nothing of quotes, so they find an agent also where the reader of commands lost its way.
#[allow(clippy::expect_used)]
static LINES: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    [
        (r"claude\s+(?:.*\s)?(?:-p|--print)\b", "Claude Code CLI"),
        (r"codex\s+(?:exec|e)\b", "Codex CLI"),
        (r"gemini\s+(?:.*\s)?(?:-p|--prompt|--yolo)\b", "Gemini CLI"),
        (r"aider\s", "Aider"),
        (r"opencode\s+run\b", "OpenCode"),
        (r"cursor-agent\b", "Cursor agent"),
        (r"goose\s+run\b", "Goose"),
    ]
    .into_iter()
    .map(|(pattern, name)| {
        let pattern = format!(r#"(?:^|[\s;&|("'`]|\\n)({pattern})"#);
        (
            Regex::new(&pattern).expect("agent patterns are valid"),
            name,
        )
    })
    .collect()
});

/// The agents `line` seems to start, each with where its name begins.
pub(crate) fn in_line(line: &str) -> impl Iterator<Item = (&'static Cli, usize)> {
    LINES.iter().filter_map(move |(pattern, name)| {
        let at = pattern.captures(line)?.get(1)?.start();
        Some((CLIS.iter().find(|cli| cli.name == *name)?, at))
    })
}

/// How much of a shell an agent may use.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Shell {
    /// No shell tool is granted explicitly.
    None,
    /// Only commands that cannot run other code or write files, e.g. `Bash(gh issue view:*)`.
    ReadOnly(String),
    /// Shell access limited to specific commands that can run other code, e.g. `Bash(npm test)`.
    Limited(String),
    /// Any command, e.g. `Bash`, `--dangerously-skip-permissions` or `--yolo`.
    Unrestricted(String),
}

impl Shell {
    /// Whether an injected instruction could turn into code the attacker chooses.
    #[must_use]
    pub fn runs_code(&self) -> bool {
        matches!(self, Self::Limited(_) | Self::Unrestricted(_))
    }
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

/// Inputs of agent actions that hold command-line arguments.
const ARGUMENT_INPUTS: &[&str] = &["claude_args", "gemini_cli_args", "codex_args", "codex-args"];

/// Inputs of agent actions that configure which tools the agent may use.
const TOOL_INPUTS: &[&str] = &["allowed_tools", "allowed-tools", "settings", "sandbox"];

#[allow(clippy::expect_used)]
static SHELL_TOOL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:Bash|run_shell_command|ShellTool|shell)\b(?:\(([^)]*)\))?")
        .expect("valid pattern")
});

#[allow(clippy::expect_used)]
static TOOLS_IN_CODE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)allowed_?tools["']?\s*[:=]\s*\[([^\]]*)\]"#).expect("valid pattern")
});

/// `gh` commands that read or write GitHub's records and nothing on the runner.
const GH_RECORDS: &[(&str, &[&str])] = &[
    (
        "issue",
        &[
            "view", "list", "status", "comment", "edit", "create", "close", "reopen", "lock",
            "unlock", "pin", "unpin", "delete",
        ],
    ),
    (
        "pr",
        &[
            "view", "list", "status", "diff", "checks", "comment", "edit", "review", "close",
            "reopen", "ready",
        ],
    ),
    ("label", &["list", "create", "edit", "delete", "clone"]),
    ("search", &["issues", "prs", "code", "commits", "repos"]),
    ("release", &["view", "list"]),
    ("run", &["view", "list"]),
    ("repo", &["view", "list"]),
];

/// Programs that cannot run another program or write a file, whatever their arguments.
const READERS: &[&str] = &[
    "cat", "ls", "head", "tail", "wc", "grep", "jq", "date", "pwd", "echo", "true",
];

/// Whether an allowed command (`gh issue view:*`) cannot run other code or write files. Anything
/// not known to be harmless is not: `git` can write files with `--output` and run its
/// configuration's commands, `find` has `-exec`, and `gh` alone has aliases and extensions.
fn is_read_only(scope: &str) -> bool {
    if scope.contains([';', '|', '&', '$', '`', '<', '>', '\n']) {
        return false;
    }
    let command = scope
        .strip_suffix(":*")
        .or_else(|| scope.strip_suffix(" *"))
        .unwrap_or(scope);
    let words = command.split_whitespace().collect::<Vec<_>>();
    match words.as_slice() {
        // `gh api` can change anything the token may, so only one exact GET counts as reading.
        ["gh", "api", rest @ ..] => {
            command == scope
                && !scope.contains('*')
                && !rest.contains(&"graphql")
                && !rest.iter().any(|word| {
                    [
                        "-X",
                        "-f",
                        "-F",
                        "--method",
                        "--field",
                        "--raw-field",
                        "--input",
                    ]
                    .iter()
                    .any(|flag| word.starts_with(flag))
                })
        }
        ["gh", noun, verb, ..] => GH_RECORDS.iter().any(|(known, verbs)| {
            noun == known && verbs.contains(&verb.strip_suffix('*').unwrap_or(verb))
        }),
        [program, rest @ ..] => {
            READERS.contains(program) && (rest.is_empty() || !program.ends_with('*'))
        }
        [] => false,
    }
}

/// The shell access a list of tools grants.
fn shell_of_tools(tools: &str) -> Shell {
    let mut runs_code: Vec<String> = Vec::new();
    let mut reads: Vec<String> = Vec::new();
    for captures in SHELL_TOOL.captures_iter(tools) {
        let tool = format!("`{}`", &captures[0]);
        match captures.get(1).map(|scope| scope.as_str().trim()) {
            None | Some("" | "*" | ":*" | "*:*") => return Shell::Unrestricted(tool),
            Some(scope) if is_read_only(scope) => reads.push(tool),
            Some(_) => runs_code.push(tool),
        }
    }
    for list in [&mut runs_code, &mut reads] {
        list.sort();
        list.dedup();
    }
    if !runs_code.is_empty() {
        Shell::Limited(runs_code.join(", "))
    } else if !reads.is_empty() {
        Shell::ReadOnly(reads.join(", "))
    } else {
        Shell::None
    }
}

/// The shell access a settings document grants: Claude Code's `permissions.allow` or Gemini's
/// core and allowed tools. Lists that deny tools grant nothing.
fn shell_of_settings(text: &str) -> Shell {
    if let Some(bypass) = bypass_in(text) {
        return Shell::Unrestricted(format!("`{bypass}`"));
    }
    let Ok(document) = serde_json::from_str::<Value>(text) else {
        // A path, or a document with expressions in it.
        return shell_of_tools(text);
    };
    [
        "/permissions/allow",
        "/tools/core",
        "/tools/allowed",
        "/coreTools",
        "/allowedTools",
    ]
    .iter()
    .filter_map(|pointer| document.pointer(pointer))
    .map(|tools| shell_of_tools(&tools.to_string()))
    .max()
    .unwrap_or(Shell::None)
}

/// The shell access a command line grants.
#[must_use]
pub fn shell_of_arguments(words: &[String], cli: Option<&Cli>) -> Shell {
    let mut shell = Shell::None;
    let mut index = 0;
    while let Some(word) = words.get(index) {
        index += 1;
        // A long quoted word is a prompt; only a settings document inside one grants anything.
        if word.contains(char::is_whitespace) && !word.starts_with('-') {
            if word.trim_start().starts_with('{') {
                shell = shell.max(shell_of_settings(word));
            }
            continue;
        }
        let (flag, inline) = match word.split_once('=') {
            Some((flag, value)) if flag.starts_with('-') => (flag, Some(value)),
            _ => (word.as_str(), None),
        };
        let next = inline.or_else(|| words.get(index).map(String::as_str));
        if let Some(bypass) = bypass_in(word) {
            shell = shell.max(Shell::Unrestricted(format!("`{bypass}`")));
        }
        if cli.is_some_and(|cli| cli.bypasses.contains(&flag)) {
            shell = shell.max(Shell::Unrestricted(format!("`{flag}`")));
        }
        match flag {
            "--approval-mode" if next == Some("yolo") => {
                shell = shell.max(Shell::Unrestricted("`--approval-mode yolo`".to_owned()));
            }
            "--full-auto" => {
                shell = shell.max(Shell::Limited(
                    "commands in a sandbox (`--full-auto`)".into(),
                ));
            }
            "--sandbox" | "-s" if next == Some("workspace-write") => {
                shell = shell.max(Shell::Limited(
                    "commands in a sandbox (`workspace-write`)".into(),
                ));
            }
            "--allowedTools" | "--allowed-tools" | "--allowedtools" | "--allow-tool" => {
                let mut tools = inline.unwrap_or_default().to_owned();
                if inline.is_none() {
                    // The list may be several words: `--allowedTools "Bash(ls)" Read`.
                    while let Some(tool) = words.get(index).filter(|word| !word.starts_with('-')) {
                        tools.push(' ');
                        tools.push_str(tool);
                        index += 1;
                    }
                }
                shell = shell.max(shell_of_tools(&tools));
            }
            "--disallowedTools" | "--disallowed-tools" | "--deny-tool" => {
                while inline.is_none()
                    && words.get(index).is_some_and(|word| !word.starts_with('-'))
                {
                    index += 1;
                }
            }
            _ => {}
        }
    }
    shell
}

/// The shell access an agent action's inputs (`with:` pairs) grant.
#[must_use]
pub fn shell_of_inputs(inputs: &[(String, String)]) -> Shell {
    inputs
        .iter()
        .map(|(key, value)| {
            let bypass = bypass_in(value).map_or(Shell::None, |bypass| {
                Shell::Unrestricted(format!("`{bypass}`"))
            });
            bypass.max(match key.as_str() {
                key if ARGUMENT_INPUTS.contains(&key) => {
                    shell_of_arguments(&shell::words(value), None)
                }
                "settings" => shell_of_settings(value),
                "sandbox" if value.trim() == "workspace-write" => {
                    Shell::Limited("commands in a sandbox (`workspace-write`)".into())
                }
                key if TOOL_INPUTS.contains(&key) => shell_of_tools(value),
                _ => Shell::None,
            })
        })
        .max()
        .unwrap_or(Shell::None)
}

/// Arguments of Codex that take its shell's write access away.
#[allow(clippy::expect_used)]
static READ_ONLY_SANDBOX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:^|[\s"'\[,])(?:--sandbox|-s)[\s"',=]+read-only\b"#).expect("valid pattern")
});

/// The shell access an agent action gives, with what it does when no input says otherwise.
#[must_use]
pub fn shell_of_action(agent: &str, inputs: &[(String, String)]) -> Shell {
    let given = shell_of_inputs(inputs);
    let input = |name: &str| {
        inputs
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map_or("", |(_, value)| value.trim())
    };
    let default = match agent {
        // Its settings can still leave the shell out, or limit it to some commands.
        "Gemini CLI" if !limits_tools(input("settings")) => {
            Shell::Unrestricted("`--yolo`, which this action always passes".to_owned())
        }
        "Codex"
            if !["read-only", ":read-only"].contains(&input("sandbox"))
                && !["read-only", ":read-only"].contains(&input("permission-profile"))
                && !READ_ONLY_SANDBOX.is_match(input("codex-args")) =>
        {
            Shell::Limited("commands in a sandbox, which this action allows by default".to_owned())
        }
        "OpenCode" => {
            Shell::Unrestricted("OpenCode, which allows every command by default".to_owned())
        }
        _ => Shell::None,
    };
    given.max(default)
}

/// Whether Gemini CLI settings name the tools there are, or leave out the shell.
fn limits_tools(settings: &str) -> bool {
    let Ok(document) = serde_json::from_str::<Value>(settings) else {
        // Expressions can keep it from being JSON.
        return ["\"core\"", "\"coreTools\""]
            .iter()
            .any(|key| settings.contains(key));
    };
    let list = |pointers: [&str; 2]| {
        pointers
            .iter()
            .find_map(|pointer| document.pointer(pointer)?.as_array())
    };
    list(["/tools/core", "/coreTools"]).is_some()
        || list(["/tools/exclude", "/excludeTools"]).is_some_and(|tools| {
            tools
                .iter()
                .any(|tool| tool == "run_shell_command" || tool == "ShellTool")
        })
}

/// Stands for the file of an agent that starts from a script the step writes itself.
pub const WRITTEN: &str = "a script this step writes";

/// An agent some step runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentUse {
    /// What reports call it.
    pub name: String,
    /// The shell access it is given.
    pub shell: Shell,
    /// The file that starts it, when that is not the workflow itself.
    pub file: Option<String>,
}

/// The agent a started command line runs, with its shell access. `assigned` holds the values the
/// script gives its variables, any of which could be among the arguments.
#[must_use]
pub fn agent_use(cli: &Cli, args: &[String], assigned: &[String], file: Option<&str>) -> AgentUse {
    let mut words = args.to_vec();
    for value in assigned {
        words.extend(
            value
                .split_whitespace()
                .map(|word| word.trim_matches(['"', '\'']).to_owned()),
        );
    }
    let given = shell_of_arguments(&words, Some(cli));
    let default = cli
        .open_by_default
        .map_or(Shell::None, |reason| Shell::Unrestricted(reason.to_owned()));
    AgentUse {
        name: cli.name.to_owned(),
        shell: given.max(default),
        file: file.map(ToOwned::to_owned),
    }
}

/// Agents that a program in another language (Python, JavaScript, ...) starts: through a library,
/// or as a command such as `["claude", "-p", prompt]`. Whole-line comments do not count.
#[must_use]
pub fn in_code(text: &str, file: Option<&str>) -> Vec<AgentUse> {
    let code = text
        .lines()
        .filter(|line| {
            let line = line.trim_start();
            !(line.starts_with('#') || line.starts_with("//"))
        })
        .collect::<Vec<_>>()
        .join("\n");
    // Every quote, comma and bracket separates the words of a command written as a list.
    let words = code
        .split(|c: char| c.is_whitespace() || "\"'`,[](){};".contains(c))
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>();
    CLIS.iter()
        .filter(|cli| {
            let command = words.iter().enumerate().any(|(at, word)| {
                let program = program_name(word);
                if !(cli.programs.contains(&program)
                    || cli.shared_programs.contains(&program)
                    || cli.packages.contains(&package_name(word).as_str()))
                {
                    return false;
                }
                let args = words[at + 1..]
                    .iter()
                    .take(40)
                    .map(|word| (*word).to_owned())
                    .collect::<Vec<_>>();
                // In running text a subcommand such as `run` is just a word: it must come next.
                cli.is_headless(&args[..args.len().min(1)])
                    || cli.is_headless(
                        &args
                            .into_iter()
                            .filter(|word| word.starts_with('-'))
                            .collect::<Vec<_>>(),
                    )
            });
            command || cli.libraries.iter().any(|library| mentions(&code, library))
        })
        .map(|cli| {
            let mut shell = bypass_in(&code).map_or(Shell::None, |bypass| {
                Shell::Unrestricted(format!("`{bypass}`"))
            });
            for captures in TOOLS_IN_CODE.captures_iter(&code) {
                shell = shell.max(shell_of_tools(&captures[1]));
            }
            if let Some(reason) = cli.open_by_default {
                shell = shell.max(Shell::Unrestricted(reason.to_owned()));
            }
            AgentUse {
                name: cli.name.to_owned(),
                shell,
                file: file.map(ToOwned::to_owned),
            }
        })
        .collect()
}

/// Whether `text` holds `name` as a whole word.
fn mentions(text: &str, name: &str) -> bool {
    let part = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-');
    text.match_indices(name).any(|(at, _)| {
        !text[..at].chars().next_back().is_some_and(part)
            && !text[at + name.len()..].chars().next().is_some_and(part)
    })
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

    fn arguments(text: &str) -> Shell {
        shell_of_arguments(&shell::words(text), None)
    }

    #[test]
    fn recognizes_agent_actions_and_their_copies() {
        for (uses, agent) in [
            ("anthropics/claude-code-action@v1", Some("Claude Code")),
            ("Anthropics/Claude-Code-Action@abc123", Some("Claude Code")),
            ("acme/claude-code-action@main", Some("Claude Code")),
            ("./vendor/claude-code-action", Some("Claude Code")),
            ("actions/checkout@v4", None),
        ] {
            assert_eq!(action_agent(uses), agent, "{uses}");
        }
    }

    #[test]
    fn recognizes_commands_that_start_agents() {
        for (command, agent) in [
            ("claude -p x", Some("Claude Code CLI")),
            ("/usr/local/bin/claude --print x", Some("Claude Code CLI")),
            ("claude 'fix it'", Some("Claude Code CLI")),
            (
                "@anthropic-ai/claude-code@latest -p x",
                Some("Claude Code CLI"),
            ),
            ("node_modules/.bin/codex exec x", Some("Codex CLI")),
            ("copilot -p x", Some("Copilot CLI")),
            ("aider-chat==0.80 --message x", Some("Aider")),
            ("nixpkgs#claude-code -- -p x", Some("Claude Code CLI")),
            ("github:google-gemini/gemini-cli -p x", Some("Gemini CLI")),
            ("claude --version", None),
            ("claude mcp add x -- npx y -p", None),
            ("codex login --with-api-key", None),
            // `goose` is also a database migration tool, and `amp`, `agent` and `q` are common.
            ("goose up", None),
            ("goose run -t x", Some("Goose")),
            ("agent --config x", None),
        ] {
            assert_eq!(
                started_by(&shell::words(command)).map(|cli| cli.name),
                agent,
                "{command}"
            );
        }
    }

    #[test]
    fn classifies_shell_access() {
        assert_eq!(
            shell_of_inputs(&inputs(&[("allowed_tools", "Bash,Read,Write")])),
            Shell::Unrestricted("`Bash`".into())
        );
        assert_eq!(
            shell_of_inputs(&inputs(&[("allowed_tools", "Bash(npm test),Read")])),
            Shell::Limited("`Bash(npm test)`".into())
        );
        assert_eq!(
            shell_of_inputs(&inputs(&[(
                "claude_args",
                "--dangerously-skip-permissions"
            )])),
            Shell::Unrestricted("`--dangerously-skip-permissions`".into())
        );
        assert_eq!(
            arguments("-p \"$P\" --allowedTools \"Bash(*)\""),
            Shell::Unrestricted("`Bash(*)`".into())
        );
        assert_eq!(
            shell_of_inputs(&inputs(&[("prompt", "use Bash to fix it")])),
            Shell::None
        );
        assert_eq!(
            arguments("-p 'never use Bash or --yolo' --disallowedTools Bash --model x"),
            Shell::None
        );
        assert_eq!(
            arguments("--allowedTools Read \"Bash(npm ci)\" -p x"),
            Shell::Limited("`Bash(npm ci)`".into())
        );
        assert_eq!(
            shell_of_inputs(&inputs(&[(
                "settings",
                r#"{"permissions": {"allow": ["Read"], "deny": ["Bash"]}}"#
            )])),
            Shell::None
        );
    }

    #[test]
    fn tells_reading_commands_from_ones_that_run_code() {
        for scope in [
            "gh issue view:*",
            "gh issue view *",
            "gh issue view*",
            "gh label list",
            "gh api repos/o/r/issues",
            "cat:*",
            "jq",
        ] {
            assert!(is_read_only(scope), "{scope}");
        }
        for scope in [
            "gh:*",
            "gh *",
            "gh issue:*",
            "gh api:*",
            "gh api *",
            "gh api repos/o/r/issues:*",
            "gh api -XPUT repos/o/r/contents/x",
            "gh api repos/o/r/dispatches -f event_type=x",
            "gh api graphql",
            "gh pr merge:*",
            "gh extension install:*",
            "gh pr checkout:*",
            "gh run download:*",
            "git log:*",
            "find:*",
            "npm test",
            "python:*",
            "echo x > .git/config",
            "cat*",
            "./scripts/label.sh:*",
        ] {
            assert!(!is_read_only(scope), "{scope}");
        }
    }

    #[test]
    fn finds_agents_started_from_code() {
        let found = |text: &str| {
            in_code(text, None)
                .into_iter()
                .map(|agent| (agent.name, agent.shell.runs_code()))
                .collect::<Vec<_>>()
        };
        let claude = |runs_code| vec![("Claude Code CLI".to_owned(), runs_code)];
        assert_eq!(
            found(
                "subprocess.run([\"claude\", \"-p\", prompt, \"--dangerously-skip-permissions\"])"
            ),
            claude(true)
        );
        assert_eq!(found("from claude_agent_sdk import query"), claude(false));
        assert_eq!(
            found(
                "query(options=ClaudeAgentOptions(allowed_tools=[\"Bash\"]))\nimport claude_agent_sdk"
            ),
            claude(true)
        );
        assert!(found("# claude -p x\nprint('claude is great')").is_empty());
        assert!(found("the goose will run").is_empty());
    }
}
