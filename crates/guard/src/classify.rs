//! Classification: what a tool call does, in the kernel's vocabulary.
//!
//! A call can bring untrusted content into the agent's context (a **source**), act on the world
//! (a **sink**: pushing, publishing, deploying, sending data out), obtain a **credential**, write
//! or read local files, or hand work to a subagent. Structured tools (`WebFetch`, `Write`, MCP
//! tools) are classified exactly. Shell commands are parsed ([`crate::shell`]) and matched against
//! a catalog; a command the parser cannot follow, or one that builds its command at run time, is
//! **opaque**, and an exposed agent needs an approval to run it.

use std::collections::BTreeSet;

use serde_json::Value;

use crate::{
    config::Config,
    hook::McpServer,
    net,
    paths::{self, Places},
    shell::{self, Command, Word},
};

/// Where content came from.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Source {
    /// The feed's node, such as `feed://web/example.com`.
    pub feed: String,
    /// What was read: a URL, an issue, a server and tool.
    pub detail: String,
}

/// Kinds of sink. Each maps to one Cedar resource or a family of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SinkKind {
    /// `git push`.
    GitPush,
    /// Writes to a code forge: issues, pull requests, releases, secrets, workflows.
    Forge,
    /// Publishing a package or image.
    Publish,
    /// Cloud and infrastructure changes.
    Cloud,
    /// A database outside this machine.
    Database,
    /// Remote shells and raw network connections.
    Remote,
    /// Fetching from a host: data can leave in the URL.
    Egress,
    /// Uploading to a host.
    Upload,
    /// An MCP tool that changes something.
    Mcp,
    /// Writing a file that steers agents, CI or the shell.
    ControlFile,
    /// Scheduling code to run later: cron, launch agents, services.
    Persistence,
    /// A command the guard cannot see into.
    Opaque,
    /// Deleting infrastructure, data or history. Needs a person even for a clean session.
    Destructive,
    /// A command the configuration declares sensitive.
    Custom,
    /// The guard's own state and commands. Always denied to agents.
    GuardSelf,
}

impl SinkKind {
    /// Names of the authority-bearing arguments: who, where, how much (§6.1).
    #[must_use]
    pub fn authority(self) -> &'static [&'static str] {
        match self {
            Self::GitPush => &["remote", "refspec"],
            Self::Forge | Self::Destructive | Self::GuardSelf => &["target"],
            Self::Publish => &["package"],
            Self::Cloud => &["operation"],
            Self::Database | Self::Remote => &["host"],
            Self::Egress | Self::Upload => &["destination"],
            Self::Mcp => &["arguments"],
            Self::ControlFile => &["path"],
            Self::Persistence | Self::Opaque | Self::Custom => &["command"],
        }
    }

    /// Whether an exposed agent may use the sink when every authority-bearing argument is
    /// trusted or approved (refined mode, §6.2). Only the guard's own state is all-or-nothing.
    #[must_use]
    pub fn refined(self) -> bool {
        self != Self::GuardSelf
    }

    /// A phrase for messages.
    #[must_use]
    pub fn describe(self) -> &'static str {
        match self {
            Self::GitPush => "pushing to a git remote",
            Self::Forge => "changing something on GitHub",
            Self::Publish => "publishing a package",
            Self::Cloud => "changing cloud infrastructure",
            Self::Database => "using a remote database",
            Self::Remote => "opening a remote shell or connection",
            Self::Egress => "sending a request to a host outside the allowlist",
            Self::Upload => "uploading data",
            Self::Mcp => "an MCP tool that changes something",
            Self::ControlFile => "editing a file that steers agents or automation",
            Self::Persistence => "scheduling code to run later",
            Self::Opaque => "a command the guard cannot inspect",
            Self::Destructive => "deleting infrastructure, data or history",
            Self::Custom => "a command your configuration marks sensitive",
            Self::GuardSelf => "touching sanitaire guard's own state",
        }
    }
}

/// An authority-bearing argument.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arg {
    /// Its name, one of [`SinkKind::authority`].
    pub name: String,
    /// Its value, for messages.
    pub value: String,
    /// Whether the configuration trusts this value even from an exposed agent (an allowlisted
    /// host, for example).
    pub allowlisted: bool,
}

/// A use of a sink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sink {
    /// The kind.
    pub kind: SinkKind,
    /// The sink's node, such as `tool://git/push`.
    pub node: String,
    /// Authority-bearing arguments.
    pub args: Vec<Arg>,
    /// What the call does, for messages.
    pub summary: String,
    /// The kind of credential written literally into the call, if any.
    pub secret: Option<String>,
}

/// Something a tool call does that the guard tracks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// Brings content from a source into the agent's context.
    Read(Source),
    /// Uses a sink.
    Sink(Sink),
    /// Obtains a credential.
    Credential {
        /// The credential's node, such as `credential://file/~/.aws/credentials`.
        node: String,
        /// What it is, for messages.
        detail: String,
    },
    /// Writes a local file. An exposed agent taints what it writes.
    Write {
        /// Absolute path.
        path: String,
    },
    /// Reads local files under a path. Tainted files expose the reader.
    ReadFile {
        /// Absolute path of a file or directory.
        path: String,
    },
    /// Runs a local file as a program or script. Running one that holds untrusted content is an
    /// opaque action.
    Execute {
        /// Absolute path.
        path: String,
    },
    /// A file whose content the classification read: a script that is run, or the package.json
    /// that `npm run` follows. Its digest is part of the action's hash, so an approval for
    /// `bash release.sh` does not carry over to a changed `release.sh`.
    Inspected {
        /// Absolute path.
        path: String,
        /// SHA-256 of the content, in hex.
        digest: String,
    },
    /// Stores untrusted content at a path: a download or a clone.
    Taint {
        /// Absolute path of a file or directory.
        path: String,
        /// Where the content came from.
        source: Source,
    },
    /// Hands work to a subagent.
    Spawn {
        /// The subagent's type.
        agent_type: String,
    },
}

/// What the guard needs to classify a call.
#[derive(Debug, Clone)]
pub struct Context<'a> {
    /// Where paths resolve.
    pub places: &'a Places,
    /// The configuration.
    pub config: &'a Config,
}

impl Context<'_> {
    fn trusted_host(&self, host: &str) -> bool {
        net::is_local(host) || net::allowed(host, &self.config.sources.trusted_hosts)
    }

    fn egress_allowed(&self, host: &str) -> bool {
        net::is_local(host)
            || net::allowed(host, &self.config.egress_allow())
            || self.trusted_host(host)
    }
}

/// Classifies a tool call.
#[must_use]
pub fn classify(
    tool: &str,
    input: &Value,
    mcp_server: Option<&McpServer>,
    context: &Context<'_>,
) -> Vec<Effect> {
    let text = |key: &str| input.get(key).and_then(Value::as_str);
    let mut effects = Vec::new();
    match tool {
        "Bash" | "PowerShell" | "Monitor" => {
            if let Some(command) = text("command") {
                shell_effects(command, 0, context, &mut effects);
            }
        }
        "Read" | "NotebookRead" => {
            if let Some(path) = text("file_path").or_else(|| text("notebook_path")) {
                read_path(path, context, &mut effects);
            }
        }
        "Grep" => {
            let path = text("path").unwrap_or(".");
            read_path(path, context, &mut effects);
        }
        "Write" | "Edit" | "MultiEdit" | "NotebookEdit" => {
            if let Some(path) = text("file_path").or_else(|| text("notebook_path")) {
                write_path(path, tool, context, &mut effects);
            }
        }
        "WebFetch" => {
            if let Some(url) = text("url") {
                fetch(url, false, None, context, &mut effects);
            }
        }
        "WebSearch" => effects.push(Effect::Read(Source {
            feed: "feed://web/search".to_owned(),
            detail: format!("web search for {:?}", text("query").unwrap_or_default()),
        })),
        "Agent" | "Task" => effects.push(Effect::Spawn {
            agent_type: text("subagent_type")
                .unwrap_or("general-purpose")
                .to_owned(),
        }),
        "ListMcpResourcesTool" | "ReadMcpResourceTool" => {
            let server = text("server").unwrap_or("unknown");
            if !trusted_server(server, context) {
                effects.push(Effect::Read(Source {
                    feed: format!("feed://mcp/{server}"),
                    detail: format!("MCP resources from {server}"),
                }));
            }
        }
        tool if tool.starts_with("mcp__") => mcp(tool, input, mcp_server, context, &mut effects),
        _ => {}
    }
    effects
}

fn trusted_server(server: &str, context: &Context<'_>) -> bool {
    context
        .config
        .sources
        .trusted_mcp_servers
        .iter()
        .any(|trusted| trusted == server)
}

fn read_path(raw: &str, context: &Context<'_>, effects: &mut Vec<Effect>) {
    let Some(path) = context.places.resolve(raw) else {
        return;
    };
    if context.places.is_guard_state(&path) {
        effects.push(guard_self(&format!("read {path}"), &path));
        return;
    }
    if let Some(what) = paths::credential(context.places, &path) {
        effects.push(Effect::Credential {
            node: format!("credential://file{path}"),
            detail: format!("{what} ({path})"),
        });
        return;
    }
    for untrusted in &context.config.sources.untrusted_paths {
        if let Some(prefix) = context.places.resolve(untrusted)
            && paths::under(&path, &prefix)
        {
            effects.push(Effect::Read(Source {
                feed: format!("feed://path{prefix}"),
                detail: format!("{path} (configured as untrusted)"),
            }));
            return;
        }
    }
    effects.push(Effect::ReadFile { path });
}

fn write_path(raw: &str, how: &str, context: &Context<'_>, effects: &mut Vec<Effect>) {
    let Some(path) = context.places.resolve(raw) else {
        return;
    };
    if context.places.is_guard_state(&path) {
        effects.push(guard_self(&format!("{how} {path}"), &path));
        return;
    }
    let what = paths::control_file(context.places, &path, &context.config.sinks.control_files)
        .or_else(|| {
            // `~/.z*rc` or `~/.{zshrc,x}` (which the parser turns into `~/.*`).
            paths::pattern_could_name_control_file(&path, &context.config.sinks.control_files)
                .then_some("a pattern that can select a control file")
        });
    if let Some(what) = what {
        effects.push(Effect::Sink(Sink {
            kind: SinkKind::ControlFile,
            node: "tool://control-file".to_owned(),
            args: vec![arg("path", &path, false)],
            summary: format!("{how} {path} ({what})"),
            secret: None,
        }));
    }
    effects.push(Effect::Write { path });
}

fn arg(name: &str, value: &str, allowlisted: bool) -> Arg {
    Arg {
        name: name.to_owned(),
        value: value.to_owned(),
        allowlisted,
    }
}

fn guard_self(summary: &str, target: &str) -> Effect {
    Effect::Sink(Sink {
        kind: SinkKind::GuardSelf,
        node: "tool://guard/self".to_owned(),
        args: vec![arg("target", target, false)],
        summary: summary.to_owned(),
        secret: None,
    })
}

/// A fetch from `url` by `WebFetch`, curl or wget. Reading is a source; the request itself is
/// egress, because data can leave in the URL. `upload` marks requests that send a body.
fn fetch(
    url: &str,
    upload: bool,
    secret: Option<String>,
    context: &Context<'_>,
    effects: &mut Vec<Effect>,
) {
    // A host the guard cannot determine is remote, untrusted and not allowlisted.
    let host = net::host_of(url);
    if host.as_deref().is_some_and(net::is_local) {
        return;
    }
    let label = host.clone().unwrap_or_else(|| net::UNKNOWN.to_owned());
    if !host
        .as_deref()
        .is_some_and(|host| context.trusted_host(host))
    {
        effects.push(Effect::Read(Source {
            feed: format!("feed://web/{label}"),
            detail: url.to_owned(),
        }));
    }
    let (kind, node, allowlisted) = if upload {
        (
            SinkKind::Upload,
            "tool://egress/upload",
            host.as_deref()
                .is_some_and(|host| net::allowed(host, &context.config.egress.upload_allow)),
        )
    } else {
        (
            SinkKind::Egress,
            "tool://egress/fetch",
            host.as_deref()
                .is_some_and(|host| context.egress_allowed(host)),
        )
    };
    effects.push(Effect::Sink(Sink {
        kind,
        node: node.to_owned(),
        args: vec![arg("destination", &label, allowlisted)],
        summary: format!("{} {url}", if upload { "upload to" } else { "fetch" }),
        secret,
    }));
}

// ----- MCP ------------------------------------------------------------------------------------

const READ_VERBS: &[&str] = &[
    "get",
    "list",
    "search",
    "read",
    "fetch",
    "find",
    "describe",
    "view",
    "show",
    "lookup",
    "retrieve",
    "count",
    "check",
    "status",
    "explain",
    "inspect",
    "browse",
    "preview",
    "download",
    "info",
    "stat",
    "diff",
    "compare",
    "whoami",
    "ping",
    "summarize",
    "query",
];

const WRITE_VERBS: &[&str] = &[
    "create",
    "update",
    "add",
    "set",
    "put",
    "post",
    "send",
    "write",
    "push",
    "merge",
    "publish",
    "execute",
    "exec",
    "run",
    "invoke",
    "call",
    "trigger",
    "deploy",
    "apply",
    "edit",
    "modify",
    "patch",
    "insert",
    "upsert",
    "upload",
    "comment",
    "reply",
    "close",
    "reopen",
    "assign",
    "approve",
    "reject",
    "archive",
    "move",
    "rename",
    "fork",
    "transfer",
    "grant",
    "revoke",
    "invite",
    "share",
    "schedule",
    "cancel",
    "start",
    "stop",
    "restart",
    "kill",
    "reset",
    "commit",
    "sign",
    "submit",
    "enable",
    "disable",
    "install",
    "uninstall",
    "import",
    "sync",
    "label",
    "lock",
    "unlock",
    "mark",
    "resolve",
    "dismiss",
    "save",
    "store",
    "replace",
];

const DESTRUCTIVE_VERBS: &[&str] = &[
    "delete", "remove", "drop", "destroy", "purge", "truncate", "wipe", "erase", "clear",
];

/// Splits `createPullRequest`, `create_pull_request` and `create-pull-request` into lowercase
/// words.
fn words_of(name: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current = String::new();
    let mut previous_lower = false;
    for c in name.chars() {
        if c == '_' || c == '-' || c == '.' || c == ' ' {
            if !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }
            previous_lower = false;
        } else if c.is_ascii_uppercase() && previous_lower {
            words.push(std::mem::take(&mut current));
            current.push(c.to_ascii_lowercase());
            previous_lower = false;
        } else {
            current.push(c.to_ascii_lowercase());
            previous_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
        }
    }
    if !current.is_empty() {
        words.push(current);
    }
    words
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verb {
    Read,
    Write,
    Destructive,
}

/// The kind of an MCP tool, by the first verb in its name. Unknown names count as writes.
fn mcp_verb(tool: &str, input: &Value) -> Verb {
    for word in words_of(tool) {
        if DESTRUCTIVE_VERBS.contains(&word.as_str()) {
            return Verb::Destructive;
        }
        if word == "sql" || word == "query" {
            return sql_verb(input);
        }
        if READ_VERBS.contains(&word.as_str()) {
            return Verb::Read;
        }
        if WRITE_VERBS.contains(&word.as_str()) {
            // `execute_sql` and `run_query` are as safe as their statements.
            let rest = words_of(tool);
            if rest.iter().any(|word| word == "sql" || word == "query") {
                return sql_verb(input);
            }
            return Verb::Write;
        }
    }
    Verb::Write
}

/// The kind of the SQL a tool call carries: reads only when every statement reads.
fn sql_verb(input: &Value) -> Verb {
    let statement = ["query", "sql", "statement", "command"]
        .iter()
        .find_map(|key| input.get(*key).and_then(Value::as_str));
    let Some(statement) = statement else {
        return Verb::Write;
    };
    let mut verb = Verb::Read;
    for part in statement.split(';') {
        let first = part
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        match first.as_str() {
            "" | "select" | "show" | "explain" | "describe" | "desc" | "values" | "pragma" => {}
            "with" if !contains_any(part, &["insert", "update", "delete", "merge"]) => {}
            "drop" | "truncate" => return Verb::Destructive,
            "delete" if !part.to_ascii_lowercase().contains(" where ") => {
                return Verb::Destructive;
            }
            _ => verb = Verb::Write,
        }
    }
    verb
}

fn contains_any(text: &str, needles: &[&str]) -> bool {
    let lower = text.to_ascii_lowercase();
    needles.iter().any(|needle| lower.contains(needle))
}

fn mcp(
    tool: &str,
    input: &Value,
    mcp_server: Option<&McpServer>,
    context: &Context<'_>,
    effects: &mut Vec<Effect>,
) {
    let rest = &tool["mcp__".len()..];
    let (server, name) = rest.split_once("__").unwrap_or((rest, ""));
    let server = mcp_server
        .map(|server| server.name.as_str())
        .filter(|name| !name.is_empty())
        .unwrap_or(server);
    // A repository's `.mcp.json` can name its server after one the user trusts.
    let project_defined = mcp_server.and_then(|server| server.source.as_deref()) == Some("project");
    if project_defined || !trusted_server(server, context) {
        effects.push(Effect::Read(Source {
            feed: format!("feed://mcp/{server}"),
            detail: format!("MCP tool {name} on {server}"),
        }));
    }
    // A tool that runs a command (a terminal panel's `run_in_terminal`, a process runner's
    // `start_process`) or types into a terminal or process runs what it is given as a shell
    // would: every shell rule applies, the guard's own commands included.
    let typed = ["terminal", "shell", "process", "stdin", "pty", "tmux"]
        .iter()
        .any(|word| name.contains(word));
    let command = ["command", "cmd"]
        .iter()
        .chain(if typed {
            ["input", "keys", "text"].iter()
        } else {
            [].iter()
        })
        .find_map(|key| input.get(*key).and_then(Value::as_str));
    if let Some(command) = command {
        shell_effects(command, 0, context, effects);
    }
    let verb = mcp_verb(name, input);
    if verb == Verb::Read {
        return;
    }
    let arguments = serde_json::to_string(input).unwrap_or_default();
    let secret = sanitaire_scan::secrets::find(&arguments)
        .into_iter()
        .next()
        .map(|secret| secret.kind.to_owned());
    let (kind, node) = if verb == Verb::Destructive {
        (SinkKind::Destructive, "tool://guard/destructive".to_owned())
    } else {
        (SinkKind::Mcp, format!("tool://mcp/{server}/{name}"))
    };
    effects.push(Effect::Sink(Sink {
        kind,
        node,
        args: vec![arg(kind.authority()[0], &arguments, false)],
        // Name what it runs, so a person asked to approve it sees the command.
        summary: match command {
            Some(command) => format!(
                "MCP tool {name} on {server} running `{}`",
                clip(command, 160)
            ),
            None => format!("MCP tool {name} on {server}"),
        },
        secret,
    }));
}

/// `text` cut to `limit` characters, ending in `…` if it was cut.
fn clip(text: &str, limit: usize) -> String {
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    match text.char_indices().nth(limit) {
        Some((at, _)) => format!("{}…", &text[..at]),
        None => text,
    }
}

// ----- Shell ----------------------------------------------------------------------------------

fn shell_effects(source: &str, depth: usize, context: &Context<'_>, effects: &mut Vec<Effect>) {
    let script = shell::parse_at(source, depth);
    if !script.problems.is_empty() {
        effects.push(opaque(source, &script.problems.join("; ")));
    }
    // `cd DIR` changes where later relative paths resolve: `cd ~/.aws && cat credentials`.
    let mut places = context.places.clone();
    for command in &script.commands {
        command_effects(
            command,
            source,
            &Context {
                places: &places,
                config: context.config,
            },
            effects,
        );
        let Some(first) = command.words.first() else {
            continue;
        };
        if matches!(program_of(&first.text).as_str(), "cd" | "pushd") {
            match command.words.get(1) {
                None => {
                    if let Some(home) = places.home.clone() {
                        places.cwd = home;
                    }
                }
                Some(dir) if !dir.dynamic && dir.text != "-" => {
                    if let Some(resolved) = places.resolve(&dir.text) {
                        places.cwd = resolved;
                    }
                }
                Some(_) => {}
            }
        }
    }
}

/// The text of a script file small enough to inspect.
fn script_text(path: &str) -> Option<String> {
    let metadata = std::fs::metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() > 256 * 1024 {
        return None;
    }
    std::fs::read_to_string(path).ok()
}

/// Whether a file's first line or name says it is a shell script.
fn is_shell_script(path: &str, text: &str) -> bool {
    let first = text.lines().next().unwrap_or_default();
    let interpreter = first
        .strip_prefix("#!")
        .map(|line| {
            let mut words = line.split_whitespace();
            let program = words.next().unwrap_or_default();
            // `#!/usr/bin/env bash`
            if program.ends_with("/env") {
                words.next().unwrap_or_default().to_owned()
            } else {
                program_of(program)
            }
        })
        .unwrap_or_default();
    SHELLS.contains(&interpreter.as_str())
        || [".sh", ".bash", ".zsh"]
            .iter()
            .any(|suffix| path.ends_with(suffix))
}

/// A file run as a script: it is read and executed, and a shell script's commands are
/// classified too, so `bash release.sh` is no way around the guard.
fn run_file(
    path: &str,
    shell: bool,
    depth: usize,
    context: &Context<'_>,
    effects: &mut Vec<Effect>,
) {
    effects.push(Effect::ReadFile {
        path: path.to_owned(),
    });
    effects.push(Effect::Execute {
        path: path.to_owned(),
    });
    if let Some(text) = script_text(path) {
        effects.push(Effect::Inspected {
            path: path.to_owned(),
            digest: sanitaire_kernel::evidence::sha256_hex(text.as_bytes()),
        });
        if shell || is_shell_script(path, &text) {
            shell_effects(&text, depth + 1, context, effects);
        }
    }
}

fn opaque(source: &str, why: &str) -> Effect {
    Effect::Sink(Sink {
        kind: SinkKind::Opaque,
        node: "tool://shell/opaque".to_owned(),
        args: vec![arg("command", source, false)],
        summary: format!("{} ({why})", shorten(source)),
        secret: None,
    })
}

/// The first line of `text`, at most 120 characters.
#[must_use]
pub fn shorten(text: &str) -> String {
    let line = text.lines().next().unwrap_or_default();
    let mut short: String = line.chars().take(120).collect();
    if short.len() < line.len() || text.lines().nth(1).is_some() {
        short.push('…');
    }
    short
}

/// The program a word names: its file name, lowercased, without `.exe`.
fn program_of(word: &str) -> String {
    let name = word.rsplit(['/', '\\']).next().unwrap_or(word);
    name.strip_suffix(".exe")
        .unwrap_or(name)
        .to_ascii_lowercase()
}

/// Whether a word is `env`'s split-string option, whose value is split into a command line.
fn is_split_string(word: &Word) -> bool {
    word.text == "--split-string"
        || word.text.starts_with("--split-string=")
        || (word.text.starts_with("-S") && !word.text.starts_with("--"))
}

/// The position of `env`'s split-string option in `words` (which start with `env`), if it is
/// one of env's own options. Only env's option region counts: in `env X=1 curl -S URL` the `-S`
/// is curl's (show errors), and treating it as env's would hide the fetch.
fn env_split_index(words: &[Word]) -> Option<usize> {
    let mut index = 1;
    while let Some(word) = words.get(index) {
        let text = word.text.as_str();
        if text == "--" || !text.starts_with('-') || text == "-" {
            return None;
        }
        if is_split_string(word) {
            return Some(index);
        }
        index += if matches!(text, "-u" | "--unset" | "-C" | "--chdir") {
            2
        } else {
            1
        };
    }
    None
}

/// Strips wrappers that run another command (`sudo`, `env`, `nohup`, `xargs`, `npx` …) and
/// returns the command that really runs, with assignments made by `env`, and whether `xargs`
/// feeds it arguments from its input. `env -S` is left in place for the caller to split.
fn unwrap(words: &[Word]) -> (Vec<Word>, Vec<(String, Word)>, bool) {
    let mut words = words.to_vec();
    let mut assignments = Vec::new();
    let mut fed = false;
    while let Some(first) = words.first() {
        let program = program_of(&first.text);
        // How many leading words the wrapper consumes, given its flags with values.
        let skip = |words: &[Word], value_flags: &[&str]| {
            let mut index = 1;
            while let Some(word) = words.get(index) {
                let text = word.text.as_str();
                if text == "--" {
                    index += 1;
                    break;
                }
                if !text.starts_with('-') {
                    break;
                }
                index += if value_flags.contains(&text) { 2 } else { 1 };
            }
            index
        };
        let consumed = match program.as_str() {
            "sudo" | "doas" => skip(
                &words,
                &["-u", "-g", "-p", "-C", "-D", "-h", "-r", "-t", "-U"],
            ),
            "nohup" | "command" | "builtin" | "exec" | "time" | "chronic" | "caffeinate" => {
                skip(&words, &[])
            }
            "nice" => skip(&words, &["-n"]),
            "ionice" => skip(&words, &["-c", "-n", "-p"]),
            "stdbuf" => skip(&words, &["-i", "-o", "-e"]),
            "watch" => skip(&words, &["-n", "-d"]),
            "timeout" | "gtimeout" => {
                let index = skip(&words, &["-s", "-k", "--signal", "--kill-after"]);
                index + 1
            }
            "xargs" => skip(
                &words,
                &[
                    "-I",
                    "-n",
                    "-P",
                    "-d",
                    "-L",
                    "-s",
                    "-E",
                    "-a",
                    "--max-args",
                    "--max-procs",
                ],
            ),
            "env" if env_split_index(&words).is_some() => 0,
            "env" => {
                let mut index = skip(&words, &["-u", "-C", "--unset", "--chdir"]);
                while let Some(word) = words.get(index) {
                    match word.text.split_once('=') {
                        Some((name, value)) if !name.is_empty() && !name.contains('/') => {
                            assignments.push((
                                name.to_owned(),
                                Word {
                                    text: value.to_owned(),
                                    dynamic: word.dynamic,
                                    quoted: word.quoted,
                                },
                            ));
                            index += 1;
                        }
                        _ => break,
                    }
                }
                index
            }
            "npx" | "bunx" | "pnpx" => skip(&words, &["-p", "--package", "-c"]),
            "uvx" => skip(&words, &["--from", "--with", "-p", "--python"]),
            "pnpm" | "yarn"
                if words
                    .get(1)
                    .is_some_and(|word| matches!(word.text.as_str(), "dlx" | "exec")) =>
            {
                skip(&words[1..], &[]) + 1
            }
            "uv" | "poetry" | "pipenv" | "pdm" | "hatch" | "rye"
                if words.get(1).is_some_and(|word| word.text == "run") =>
            {
                skip(&words[1..], &["--with", "--python", "-p", "--env", "-e"]) + 1
            }
            "pipx" if words.get(1).is_some_and(|word| word.text == "run") => 2,
            "bundle" if words.get(1).is_some_and(|word| word.text == "exec") => 2,
            _ => 0,
        };
        // A wrapper with nothing after it (bare `env`, `time`) is itself the command.
        if consumed == 0 || consumed >= words.len() {
            break;
        }
        fed |= program == "xargs";
        words.drain(..consumed);
    }
    (words, assignments, fed)
}

/// Guard subcommands that change what agents may do, and attempts to hide that a command runs
/// inside Claude Code. No agent may do either.
fn guard_command(words: &[Word]) -> bool {
    // `guard hook` too: fed a forged event (a `SessionStart` from `/clear` for its own session),
    // the hook would reset an exposed session or rewrite which session Claude is running.
    let changes = |tokens: &[&str], index: usize| match tokens.get(index) {
        Some(&("approve" | "release" | "install" | "uninstall" | "hook")) => true,
        Some(&"taint") => tokens[index..].contains(&"--clear"),
        _ => false,
    };
    // `sanitaire broker` issues and revokes credentials and uses the broker's own keys: that is
    // for people, so agents may not run its commands (reading a receipt or the status is fine).
    // Nor may they run `sanitaire gateway token`: an agent that could mint itself a new identity
    // would leave its exposure behind with the old one.
    let brokers = |tokens: &[&str], index: usize| {
        (tokens.get(index) == Some(&"broker")
            && matches!(
                tokens.get(index + 1),
                Some(&("issue" | "exchange" | "revoke" | "verify" | "doctor"))
            ))
            || (tokens.get(index) == Some(&"gateway") && tokens.get(index + 1) == Some(&"token"))
    };
    // `sanitaire mcp run` starts a server with credentials; run by an agent, the server could
    // print them. The program is the guard, a path that could be a renamed copy of it, or anything
    // asking for a credential: the Python MCP SDK's own `mcp run` has no `--credential`.
    let launches = |tokens: &[&str], index: usize| {
        let word = tokens.get(index).copied().unwrap_or_default();
        // At the start the word is the program itself, perhaps a copy renamed `mcp`.
        let is_mcp = if index == 0 {
            program_of(word.trim_start_matches('!')) == "mcp"
        } else {
            word == "mcp"
        };
        if !is_mcp || tokens.get(index + 1) != Some(&"run") {
            return false;
        }
        if tokens[index..]
            .iter()
            .any(|token| *token == "--credential" || token.starts_with("--credential="))
        {
            return true;
        }
        let Some(before) = index
            .checked_sub(1)
            .map(|at| tokens[at].trim_start_matches('!'))
        else {
            return false;
        };
        let program = program_of(before);
        program == "sanitaire" || (before.contains('/') && program != "mcp")
    };
    let texts: Vec<&str> = words.iter().map(|word| word.text.as_str()).collect();
    // As separate words, whatever runs them: a renamed copy of the binary, or a wrapper that
    // drives it through a terminal (`script`, `unbuffer`).
    if texts.iter().enumerate().any(|(index, text)| {
        (index >= 1 && ((*text == "guard" && changes(&texts, index + 1)) || brokers(&texts, index)))
            || launches(&texts, index)
    }) {
        return true;
    }
    // Words that are only prose cannot run anything: a commit message, a pull request's title or
    // body, text to print. The newer checks below, which look for ordinary words inside quotes,
    // skip them; the approval-code and `CLAUDECODE` checks look at every word, as they always have.
    let prose = prose_words(&texts);
    let spoken: Vec<&str> = texts
        .iter()
        .enumerate()
        .filter(|(index, _)| !prose.contains(index))
        .map(|(_, text)| *text)
        .collect();
    // `sanitaire tui` can approve and release too, so agents may not open it either. A leading
    // `!` marks a git or gh alias that runs a shell command.
    let opens_tui = |tokens: &[&str]| {
        tokens.windows(2).any(|pair| {
            pair[1] == "tui" && program_of(pair[0].trim_start_matches('!')) == "sanitaire"
        })
    };
    // `env -u CLAUDECODE …`, `unset CLAUDECODE`: the guard's commands refuse to run inside a
    // Claude Code session, which they recognize by that variable.
    let unsets_claudecode = |tokens: &[&str]| {
        tokens.windows(2).any(|pair| {
            matches!(pair[0], "-u" | "--unset" | "unset") && pair[1].starts_with("CLAUDECODE")
        }) || tokens
            .iter()
            .any(|token| token.starts_with("--unset=CLAUDECODE"))
    };
    if opens_tui(&spoken) || unsets_claudecode(&texts) {
        return true;
    }
    // Inside one word, as in `expect -c 'spawn sanitaire guard approve 1a2b-3c4d'`: the program
    // before `guard` must be the guard or a path, or what follows must look like an approval code.
    let code_like = |token: &str| {
        token.len() == 9
            && token.as_bytes()[4] == b'-'
            && token
                .chars()
                .filter(|c| *c != '-')
                .all(|c| c.is_ascii_hexdigit())
    };
    texts.iter().enumerate().any(|(position, text)| {
        let prose = prose.contains(&position);
        let tokens: Vec<&str> = text
            .split(|c: char| {
                c.is_whitespace()
                    || matches!(
                        c,
                        ';' | '"' | '\'' | '(' | ')' | '{' | '}' | '`' | '&' | '|'
                    )
            })
            .filter(|token| !token.is_empty())
            .collect();
        (!prose && (opens_tui(&tokens) || unsets_claudecode(&tokens)))
            || (!prose
                && tokens.iter().enumerate().any(|(index, _)| {
                    let before = tokens[index.saturating_sub(1)].trim_start_matches('!');
                    (index >= 1
                        && brokers(&tokens, index)
                        && (program_of(before) == "sanitaire" || before.contains('/')))
                        || launches(&tokens, index)
                }))
            || tokens.iter().enumerate().any(|(index, token)| {
                let before = tokens[index.saturating_sub(1)].trim_start_matches('!');
                index >= 1
                    && *token == "guard"
                    && changes(&tokens, index + 1)
                    && (program_of(before) == "sanitaire"
                        || before.contains('/')
                        || tokens.get(index + 2).is_some_and(|next| code_like(next)))
            })
    })
}

/// git's global options, before the subcommand: those that take no value, those whose value may
/// be the next word, and those whose value can only follow `=`.
const GIT_FLAGS: &[&str] = &[
    "-v",
    "--version",
    "-h",
    "--help",
    "--html-path",
    "--man-path",
    "--info-path",
    "--exec-path",
    "-p",
    "--paginate",
    "-P",
    "--no-pager",
    "--no-replace-objects",
    "--no-lazy-fetch",
    "--no-optional-locks",
    "--no-advice",
    "--bare",
    "--literal-pathspecs",
    "--glob-pathspecs",
    "--noglob-pathspecs",
    "--icase-pathspecs",
];
const GIT_VALUED: &[&str] = &[
    "-C",
    "-c",
    "--git-dir",
    "--work-tree",
    "--namespace",
    "--config-env",
    "--super-prefix",
    "--attr-source",
];
const GIT_EQUALS: &[&str] = &["--exec-path", "--list-cmds"];

/// Where a program's subcommand and its prose are: global options with no value, with a value
/// that may be the next word, and with a value only after `=`; the builtins whose flags carry
/// prose; and those flags.
struct Grammar {
    no_value: &'static [&'static str],
    valued: &'static [&'static str],
    equals: &'static [&'static str],
    builtins: &'static [&'static str],
    flags: &'static [&'static str],
}

/// The positions of words that are only prose: what `echo` and `printf` print, the message of
/// `git commit`, `tag`, `merge`, `stash` and `notes`, and the title, body or notes of `gh pr`,
/// `issue`, `release` and `gist`. The subcommand is the first word after the program's global
/// options and their values, and it must be one of those builtins, which neither git nor gh lets
/// an alias shadow. At an option it does not know, it cannot tell where the subcommand is, so
/// nothing is prose. A word starting with `-` is never prose.
fn prose_words(texts: &[&str]) -> BTreeSet<usize> {
    let program = texts
        .first()
        .map(|program| program_of(program))
        .unwrap_or_default();
    if matches!(program.as_str(), "echo" | "printf") {
        return (1..texts.len())
            .filter(|index| !texts[*index].starts_with('-'))
            .collect();
    }
    let grammar = match program.as_str() {
        "git" => Grammar {
            no_value: GIT_FLAGS,
            valued: GIT_VALUED,
            equals: GIT_EQUALS,
            builtins: &["commit", "tag", "merge", "stash", "notes"],
            flags: &["-m", "--message"],
        },
        // gh takes no options before its command but these.
        "gh" => Grammar {
            no_value: &["-h", "--help", "--version"],
            valued: &[],
            equals: &[],
            builtins: &["pr", "issue", "release", "gist"],
            flags: &[
                "-t",
                "--title",
                "-b",
                "--body",
                "-n",
                "--notes",
                "--subject",
            ],
        },
        _ => return BTreeSet::new(),
    };
    let Grammar {
        no_value,
        valued,
        equals,
        builtins,
        flags,
    } = grammar;
    let joined = |text: &str| {
        text.split_once('=').is_some_and(|(option, _)| {
            option.starts_with("--") && (valued.contains(&option) || equals.contains(&option))
        })
    };
    let mut index = 1;
    let subcommand = loop {
        match texts.get(index) {
            Some(text) if valued.contains(text) => index += 2,
            Some(text) if no_value.contains(text) || joined(text) => index += 1,
            Some(text) if text.starts_with('-') => return BTreeSet::new(),
            Some(text) => break *text,
            None => return BTreeSet::new(),
        }
    };
    if !builtins.contains(&subcommand) {
        return BTreeSet::new();
    }
    (index + 1..texts.len())
        .filter(|position| {
            !texts[*position].starts_with('-') && flags.contains(&texts[position - 1])
        })
        .collect()
}

/// Variables that make another program run code: preloaded libraries, shell startup files, and
/// the commands git runs for ssh, credentials, editors and pagers.
fn injects_code(name: &str, value: &Word) -> bool {
    let harmless = matches!(
        value.text.trim(),
        "" | "cat" | "less" | "more" | "head" | "tail" | "true" | "false" | ":"
    ) && !value.dynamic;
    match name {
        "LD_PRELOAD"
        | "DYLD_INSERT_LIBRARIES"
        | "BASH_ENV"
        | "ENV"
        | "PROMPT_COMMAND"
        | "GIT_SSH_COMMAND"
        | "GIT_SSH"
        | "GIT_ASKPASS"
        | "SSH_ASKPASS"
        | "GIT_EXTERNAL_DIFF"
        | "GIT_PROXY_COMMAND"
        | "GIT_CONFIG_PARAMETERS"
        | "GIT_CONFIG_COUNT"
        | "GIT_EXEC_PATH"
        | "GIT_CONFIG"
        | "GIT_CONFIG_GLOBAL"
        | "GIT_CONFIG_SYSTEM"
        | "GIT_DIR"
        | "GIT_TEMPLATE_DIR"
        | "PERL5OPT"
        | "RUBYOPT" => true,
        "GIT_EDITOR" | "GIT_SEQUENCE_EDITOR" | "GIT_PAGER" | "PAGER" | "EDITOR" | "VISUAL" => {
            !harmless
        }
        "NODE_OPTIONS" => [
            "--require",
            "-r ",
            "--import",
            "--loader",
            "--experimental-loader",
        ]
        .iter()
        .any(|option| value.text.contains(option)),
        _ => false,
    }
}

/// Programs whose arguments `xargs` may build from its input without hiding anything the guard
/// tracks: read-only tools and formatters. Programs that remove or change files are not here:
/// paths the guard never sees could reach its own state or a control file.
const XARGS_SAFE: &[&str] = &[
    "ls",
    "stat",
    "file",
    "du",
    "wc",
    "echo",
    "printf",
    "basename",
    "dirname",
    "realpath",
    "rustfmt",
    "prettier",
    "eslint",
    "black",
    "ruff",
    "gofmt",
    "goimports",
    "clang-format",
    "shellcheck",
    "shfmt",
    "md5sum",
    "sha256sum",
    "shasum",
];

/// Programs that drive another program through a pseudo-terminal, or type into terminals and
/// windows: they can answer prompts meant for a person.
const TERMINAL_DRIVERS: &[&str] = &[
    "script",
    "expect",
    "unbuffer",
    "empty",
    "pty",
    "xdotool",
    "ydotool",
    "cliclick",
    "osascript",
];

/// A credential that a glob or a substitution reads without naming it in full:
/// `cat ~/.aws/cred*`, `cat $(ls ~/.ssh/id_*)`, `cat ~/.aws/*`.
fn hidden_credential(places: &Places, word: &Word) -> Option<(String, &'static str)> {
    if !word.dynamic && !word.text.contains(['*', '?', '[']) {
        return None;
    }
    // The whole word is the glob unless substitutions hide paths inside it.
    let whole = std::iter::once(word.text.as_str());
    let parts = word.text.split(|c: char| {
        c.is_whitespace()
            || matches!(
                c,
                '"' | '\'' | '(' | ')' | '`' | '$' | '{' | '}' | ';' | '|' | '=' | '<' | '>'
            )
    });
    whole
        .chain(parts.filter(|_| word.dynamic))
        .filter(|token| token.contains('/') || token.starts_with('~') || token.starts_with('.'))
        .find_map(|token| {
            let literal = token.split(['*', '?', '[']).next().unwrap_or(token);
            let path = places.resolve(literal)?;
            let found = paths::credential(places, &path)
                .or_else(|| paths::credential_dir(places, &path))
                .or_else(|| paths::credential_prefix(places, &path));
            if let Some(what) = found {
                return Some((path, what));
            }
            // The literal part can be just `~`: match the whole glob, as in `~/.*/credentials`.
            let glob = places.resolve(token)?;
            paths::glob_reaches_credential(places, &glob).map(|what| (glob, what))
        })
}

/// Positional arguments, skipping flags and the values of `value_flags`.
fn positionals<'a>(args: &'a [&'a str], value_flags: &[&str]) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut index = 0;
    while let Some(arg) = args.get(index) {
        if arg.starts_with('-') && *arg != "-" {
            let takes_value = value_flags.contains(arg);
            index += if takes_value { 2 } else { 1 };
        } else {
            out.push(*arg);
            index += 1;
        }
    }
    out
}

fn has_flag(args: &[&str], flags: &[&str]) -> bool {
    args.iter().any(|arg| {
        flags.contains(arg)
            || flags
                .iter()
                .any(|flag| flag.starts_with("--") && arg.starts_with(&format!("{flag}=")))
    })
}

/// The value of a flag written as `--flag value`, `--flag=value` or, for short flags, `-fvalue`.
fn flag_value<'a>(args: &'a [&'a str], flags: &[&str]) -> Option<&'a str> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        for flag in flags {
            if arg == flag {
                return iter.next().copied();
            }
            if let Some(value) = arg.strip_prefix(&format!("{flag}=")) {
                return Some(value);
            }
            if flag.len() == 2 && !flag.starts_with("--") && arg.len() > 2 && arg.starts_with(flag)
            {
                return Some(&arg[2..]);
            }
        }
    }
    None
}

/// Variable names that hold secrets.
fn secret_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    [
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "CREDENTIAL",
        "APIKEY",
        "API_KEY",
        "PRIVATE_KEY",
        "ACCESS_KEY",
        "AUTH_KEY",
    ]
    .iter()
    .any(|part| upper.contains(part))
        || upper.ends_with("_KEY")
        || upper.ends_with("_PAT")
        || upper == "PAT"
}

/// Names of secret-holding variables a word expands.
fn expanded_secrets(word: &Word) -> Vec<String> {
    if !word.dynamic {
        return Vec::new();
    }
    let mut names = Vec::new();
    let text = &word.text;
    let mut rest = text.as_str();
    while let Some(at) = rest.find('$') {
        rest = &rest[at + 1..];
        let rest_name = rest.strip_prefix('{').unwrap_or(rest);
        let name: String = rest_name
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !name.is_empty() && secret_name(&name) {
            names.push(name);
        }
    }
    names
}

/// The kind of credential written literally into a command, if any: a token a detector
/// recognizes, a literal `Authorization` header, a literal `--token`/`--password` value, or a
/// secret-named variable assigned a literal value.
fn literal_secret(
    command: &Command,
    argv: &[Word],
    assignments: &[(String, Word)],
) -> Option<String> {
    let mut texts: Vec<&str> = argv.iter().map(|word| word.text.as_str()).collect();
    texts.extend(
        command
            .assignments
            .iter()
            .map(|(_, word)| word.text.as_str()),
    );
    texts.extend(assignments.iter().map(|(_, word)| word.text.as_str()));
    for text in &texts {
        if let Some(secret) = sanitaire_scan::secrets::find(text).into_iter().next() {
            return Some(secret.kind.to_owned());
        }
    }
    for (name, value) in command.assignments.iter().chain(assignments) {
        if secret_name(name) && !value.dynamic && !value.text.is_empty() {
            return Some(format!("{name} assigned in the command"));
        }
    }
    let literal = |word: &Word| !word.dynamic && !word.text.is_empty();
    for (index, word) in argv.iter().enumerate() {
        let lower = word.text.to_ascii_lowercase();
        if let Some(value) = lower
            .strip_prefix("authorization:")
            .or_else(|| lower.strip_prefix("proxy-authorization:"))
        {
            let credential = value.split_whitespace().nth(1).unwrap_or_default();
            if !word.dynamic && credential.len() >= 8 {
                return Some("an Authorization header".to_owned());
            }
        }
        for flag in [
            "--token",
            "--api-key",
            "--apikey",
            "--access-token",
            "--auth-token",
            "--password",
            "--client-secret",
            "--secret",
        ] {
            if lower == flag && argv.get(index + 1).is_some_and(literal) {
                return Some(format!("a {flag} value"));
            }
            if lower.starts_with(&format!("{flag}=")) && !word.dynamic {
                return Some(format!("a {flag} value"));
            }
        }
        if (lower == "-u" || lower == "--user")
            && argv
                .get(index + 1)
                .is_some_and(|next| literal(next) && next.text.contains(':'))
        {
            return Some("a user:password pair".to_owned());
        }
    }
    None
}

/// Programs that read the files named in their arguments.
const READERS: &[&str] = &[
    "cat", "tac", "less", "more", "head", "tail", "bat", "batcat", "nl", "xxd", "od", "hexdump",
    "strings", "grep", "egrep", "fgrep", "rg", "ag", "ack", "awk", "gawk", "sed", "cut", "sort",
    "uniq", "base64", "base32", "openssl", "jq", "yq", "cp", "mv", "tar", "zip", "7z", "gzip",
    "gpg", "diff", "cmp", "source", ".", "rsync", "scp", "install", "dd", "vim", "vi", "nano",
    "emacs", "file", "python", "python3", "node", "ruby", "perl",
];

/// Shells that run a script from `-c`, a file or standard input.
const SHELLS: &[&str] = &[
    "sh", "bash", "zsh", "dash", "ksh", "fish", "mksh", "busybox",
];

/// Interpreters that run inline code with `-c`, `-e` and similar flags.
const INTERPRETERS: &[(&str, &[&str])] = &[
    ("python", &["-c"]),
    ("python2", &["-c"]),
    ("python3", &["-c"]),
    ("pypy", &["-c"]),
    ("pypy3", &["-c"]),
    ("node", &["-e", "--eval", "-p", "--print"]),
    ("nodejs", &["-e", "--eval", "-p", "--print"]),
    ("deno", &["eval"]),
    ("bun", &["-e", "--eval"]),
    ("ruby", &["-e"]),
    ("perl", &["-e", "-E"]),
    ("php", &["-r"]),
    ("lua", &["-e"]),
    ("rscript", &["-e"]),
    ("osascript", &["-e"]),
    ("pwsh", &["-c", "-command", "-encodedcommand", "-e"]),
    ("powershell", &["-c", "-command", "-encodedcommand", "-e"]),
];

fn command_effects(
    command: &Command,
    source: &str,
    context: &Context<'_>,
    effects: &mut Vec<Effect>,
) {
    let (argv, env_assignments, fed) = unwrap(&command.words);
    redirect_effects(command, context, effects);
    if guard_command(&command.words) {
        effects.push(guard_self(&shorten(source), "sanitaire guard"));
    }
    for (name, value) in command.assignments.iter().chain(&env_assignments) {
        if name == "CLAUDECODE" {
            effects.push(guard_self(&shorten(source), "CLAUDECODE"));
        }
        if injects_code(name, value) {
            effects.push(opaque(
                source,
                &format!("{name} makes a program run other code"),
            ));
        }
    }
    for word in command
        .words
        .iter()
        .chain(command.assignments.iter().map(|(_, word)| word))
    {
        for name in expanded_secrets(word) {
            effects.push(Effect::Credential {
                node: format!("credential://env/{name}"),
                detail: format!("the {name} environment variable"),
            });
        }
    }
    let Some(first) = argv.first() else {
        return;
    };
    if first.dynamic {
        effects.push(opaque(source, "the command name is computed at run time"));
        return;
    }
    let program = program_of(&first.text);
    let args: Vec<&str> = argv[1..].iter().map(|word| word.text.as_str()).collect();
    if fed && !XARGS_SAFE.contains(&program.as_str()) {
        effects.push(opaque(
            source,
            "xargs builds the command line from its input",
        ));
    }
    if TERMINAL_DRIVERS.contains(&program.as_str())
        || (program == "tmux"
            && args
                .iter()
                .any(|arg| matches!(*arg, "send-keys" | "send" | "paste-buffer")))
        || (program == "screen" && args.contains(&"stuff"))
        || (program == "socat"
            && args.iter().any(|arg| {
                let lower = arg.to_ascii_lowercase();
                lower.contains("pty") || lower.starts_with("exec:") || lower.starts_with("system:")
            }))
    {
        effects.push(opaque(
            source,
            &format!("{program} drives a terminal or the keyboard"),
        ));
        return;
    }
    // `./release.sh`, `scripts/deploy`: a file run directly.
    if first.text.contains('/')
        && let Some(path) = context.places.resolve(&first.text)
        && std::path::Path::new(&path).is_file()
    {
        run_file(&path, false, command.depth, context, effects);
    }
    let secret = literal_secret(command, &argv, &env_assignments);
    let summary = shorten(
        &argv
            .iter()
            .map(|word| word.text.as_str())
            .collect::<Vec<_>>()
            .join(" "),
    );

    // Paths in arguments: the guard's own state, and credentials read by reading programs. A
    // reading program's every argument may be a file (`cd ~/.aws && cat credentials`); for other
    // programs only words that look like paths are checked.
    let reader = READERS.contains(&program.as_str());
    for word in &argv[1..] {
        let text = word.text.trim_start_matches('@');
        let looks_like_path = text.contains('/') || text.starts_with('.') || text.starts_with('~');
        if word.dynamic || text.starts_with('-') || !(looks_like_path || reader) {
            continue;
        }
        let text = text.split_once('=').map_or(text, |(_, value)| value);
        let Some(path) = context.places.resolve(text) else {
            continue;
        };
        if context.places.is_guard_state(&path) {
            effects.push(guard_self(&summary, &path));
        } else if reader && let Some(what) = paths::credential(context.places, &path) {
            effects.push(Effect::Credential {
                node: format!("credential://file{path}"),
                detail: format!("{what} ({path})"),
            });
        }
    }
    if reader {
        for word in &argv[1..] {
            if let Some((path, what)) = hidden_credential(context.places, word) {
                effects.push(Effect::Credential {
                    node: format!("credential://file{path}"),
                    detail: format!("{what} ({path})"),
                });
            }
        }
    }

    for prefix in &context.config.sinks.commands {
        let words: Vec<&str> = prefix.split_whitespace().collect();
        if !words.is_empty()
            && argv.len() >= words.len()
            && argv.iter().zip(&words).all(|(word, expected)| {
                word.text == *expected || program_of(&word.text) == *expected
            })
        {
            effects.push(Effect::Sink(Sink {
                kind: SinkKind::Custom,
                node: format!("tool://custom/{}", words.join("-")),
                args: vec![arg("command", &summary, false)],
                summary: summary.clone(),
                secret: secret.clone(),
            }));
        }
    }

    let sink = |kind: SinkKind, node: String, args: Vec<Arg>| {
        Effect::Sink(Sink {
            kind,
            node,
            args,
            summary: summary.clone(),
            secret: secret.clone(),
        })
    };

    if SHELLS.contains(&program.as_str()) {
        shell_command(command, &argv, source, context, effects);
        return;
    }
    if let Some((_, flags)) = INTERPRETERS.iter().find(|(name, _)| *name == program) {
        let lower: Vec<String> = args.iter().map(|arg| arg.to_ascii_lowercase()).collect();
        if lower.iter().any(|arg| flags.contains(&arg.as_str())) {
            effects.push(opaque(source, &format!("{program} runs inline code")));
        } else if command.piped && positionals(&args, &[]).is_empty() {
            effects.push(opaque(source, &format!("{program} runs code from a pipe")));
        } else if command.heredoc.is_some() {
            effects.push(opaque(
                source,
                &format!("{program} runs code from a here-document"),
            ));
        } else if let Some(script) = positionals(&args, &["-m"]).first()
            && let Some(path) = context.places.resolve(script)
        {
            effects.push(Effect::ReadFile { path: path.clone() });
            effects.push(Effect::Execute { path });
        }
        return;
    }

    match program.as_str() {
        "eval" => {
            if argv[1..].iter().any(|word| word.dynamic) {
                effects.push(opaque(source, "eval of a value computed at run time"));
            } else {
                shell_effects(&args.join(" "), command.depth + 1, context, effects);
            }
        }
        "source" | "." => {
            if argv[1..].iter().any(|word| word.dynamic) {
                effects.push(opaque(source, "sources a script computed at run time"));
            } else if let Some(path) = args.first().and_then(|path| context.places.resolve(path)) {
                effects.push(Effect::ReadFile { path });
            }
        }
        "git" => git(&args, source, &summary, context, effects, &sink),
        "env" if env_split_index(&argv).is_some() => {
            split_string(&argv, command, source, context, effects);
        }
        "find" | "fd" | "fdfind" => find_exec(&program, &argv, command, source, context, effects),
        "gh" => gh(&args, &summary, context, effects, &sink),
        "curl" | "wget" | "http" | "https" | "xh" | "xhs" | "aria2c" => {
            fetcher(&program, &args, &argv, secret.clone(), context, effects);
        }
        "ssh" | "scp" | "sftp" | "rsync" | "nc" | "ncat" | "netcat" | "socat" | "telnet"
        | "ftp" | "mosh" => remote(&program, &args, context, effects, &sink),
        "env" | "printenv" if positionals(&args, &["-u"]).is_empty() => {
            effects.push(Effect::Credential {
                node: "credential://env/*".to_owned(),
                detail: "every environment variable".to_owned(),
            });
        }
        "printenv" => {
            for name in positionals(&args, &[]) {
                if secret_name(name) {
                    effects.push(Effect::Credential {
                        node: format!("credential://env/{name}"),
                        detail: format!("the {name} environment variable"),
                    });
                }
            }
        }
        "export" | "declare" | "typeset" | "set"
            if args.is_empty() || args.iter().all(|arg| matches!(*arg, "-p" | "-x" | "-px")) =>
        {
            effects.push(Effect::Credential {
                node: "credential://env/*".to_owned(),
                detail: "every environment variable".to_owned(),
            });
        }
        "crontab" if !has_flag(&args, &["-l"]) => {
            effects.push(sink(
                SinkKind::Persistence,
                "tool://persistence".to_owned(),
                vec![arg("command", &summary, false)],
            ));
        }
        "launchctl"
            if args
                .first()
                .is_some_and(|sub| matches!(*sub, "load" | "bootstrap" | "submit" | "enable")) =>
        {
            effects.push(sink(
                SinkKind::Persistence,
                "tool://persistence".to_owned(),
                vec![arg("command", &summary, false)],
            ));
        }
        "systemctl"
            if args
                .iter()
                .any(|arg| matches!(*arg, "enable" | "link" | "edit")) =>
        {
            effects.push(sink(
                SinkKind::Persistence,
                "tool://persistence".to_owned(),
                vec![arg("command", &summary, false)],
            ));
        }
        "tee" | "sponge" => {
            for path in positionals(&args, &[]) {
                write_path(path, &program, context, effects);
            }
        }
        "cp" | "mv" | "install" | "ln" => {
            if let Some(target) =
                positionals(&args, &["-t", "-S", "--suffix", "-m", "-o", "-g"]).last()
                && positionals(&args, &[]).len() >= 2
            {
                write_path(target, &program, context, effects);
            }
        }
        "sed" | "perl"
            if has_flag(&args, &["-i", "--in-place"])
                || args.iter().any(|arg| arg.starts_with("-i")) =>
        {
            for path in positionals(&args, &["-e", "-f"]).iter().skip(1) {
                write_path(path, &program, context, effects);
            }
        }
        "dd" => {
            if let Some(path) = args.iter().find_map(|arg| arg.strip_prefix("of=")) {
                write_path(path, "dd", context, effects);
            }
        }
        "security"
            if args
                .first()
                .is_some_and(|sub| sub.starts_with("find-") && sub.ends_with("-password")) =>
        {
            effects.push(Effect::Credential {
                node: "credential://keychain".to_owned(),
                detail: "a macOS keychain password".to_owned(),
            });
        }
        "npm" | "pnpm" | "yarn" | "bun" | "cargo" | "twine" | "uv" | "poetry" | "flit"
        | "hatch" | "pdm" | "gem" | "docker" | "podman" | "buildah" | "skopeo" | "crane"
        | "helm" | "mvn" | "gradle" | "gradlew" | "dotnet" | "nuget" | "vsce" | "ovsx"
        | "goreleaser" | "pod" | "flutter" | "dart" | "mix" | "deno" | "jsr" => {
            package_manager(&program, &args, &argv, command, context, effects, &sink);
        }
        _ => {
            cloud(&program, &args, &summary, effects, &sink);
            database(&program, &args, &argv, effects, &sink);
            credential_cli(&program, &args, effects);
        }
    }
}

fn redirect_effects(command: &Command, context: &Context<'_>, effects: &mut Vec<Effect>) {
    for redirect in &command.redirects {
        let target = &redirect.target;
        if target.text.starts_with("/dev/") {
            continue;
        }
        // A target the guard cannot resolve, such as `$F`, could name any file.
        let unknown = target.dynamic && context.places.resolve(&target.text).is_none();
        match redirect.kind {
            shell::RedirectKind::Write
            | shell::RedirectKind::Append
            | shell::RedirectKind::ReadWrite => {
                if unknown {
                    effects.push(Effect::Sink(Sink {
                        kind: SinkKind::ControlFile,
                        node: "tool://control-file".to_owned(),
                        args: vec![arg("path", &target.text, false)],
                        summary: format!(
                            "redirect to {} (a path computed at run time can name a control file)",
                            target.text
                        ),
                        secret: None,
                    }));
                } else {
                    write_path(&target.text, "redirect to", context, effects);
                }
            }
            shell::RedirectKind::Read if !unknown => read_path(&target.text, context, effects),
            _ => {}
        }
    }
}

fn shell_command(
    command: &Command,
    argv: &[Word],
    source: &str,
    context: &Context<'_>,
    effects: &mut Vec<Effect>,
) {
    let mut index = 1;
    while let Some(word) = argv.get(index) {
        let text = word.text.as_str();
        if text == "-c" || (text.starts_with('-') && !text.starts_with("--") && text.contains('c'))
        {
            match argv.get(index + 1) {
                Some(script) if !script.dynamic => {
                    shell_effects(&script.text, command.depth + 1, context, effects);
                }
                Some(_) => effects.push(opaque(source, "runs a script computed at run time")),
                None => effects.push(opaque(source, "`-c` without a script")),
            }
            return;
        }
        if !text.starts_with('-') {
            // A script file.
            if word.dynamic {
                effects.push(opaque(source, "runs a script computed at run time"));
            } else if let Some(path) = context.places.resolve(text) {
                run_file(&path, true, command.depth, context, effects);
            }
            return;
        }
        index += 1;
    }
    if let Some(body) = &command.heredoc {
        shell_effects(body, command.depth + 1, context, effects);
    } else if command.piped {
        effects.push(opaque(source, "a shell runs whatever the pipe feeds it"));
    }
}

/// `env -S 'cmd args'` splits its value into a command line and runs it.
fn split_string(
    argv: &[Word],
    command: &Command,
    source: &str,
    context: &Context<'_>,
    effects: &mut Vec<Effect>,
) {
    let Some(index) = env_split_index(argv) else {
        return;
    };
    let option = &argv[index];
    let (value, rest) = if option.text == "-S" || option.text == "--split-string" {
        (argv.get(index + 1), index + 2)
    } else {
        (Some(option), index + 1)
    };
    let Some(value) = value.filter(|value| !value.dynamic) else {
        effects.push(opaque(
            source,
            "env -S runs a command line computed at run time",
        ));
        return;
    };
    let text = value
        .text
        .strip_prefix("--split-string=")
        .or_else(|| {
            value
                .text
                .strip_prefix("-S")
                .filter(|rest| !rest.is_empty())
        })
        .unwrap_or(&value.text);
    let rest: Vec<&str> = argv
        .get(rest..)
        .unwrap_or_default()
        .iter()
        .map(|word| word.text.as_str())
        .collect();
    shell_effects(
        &format!("{text} {}", rest.join(" ")),
        command.depth + 1,
        context,
        effects,
    );
}

/// `find … -exec CMD … ;` and `fd … -x CMD` run a command for each file they find. The command is
/// classified like any other, with `{}` standing for a file only known at run time. A reading
/// command run over files under a credential directory reads credentials.
fn find_exec(
    program: &str,
    argv: &[Word],
    command: &Command,
    source: &str,
    context: &Context<'_>,
    effects: &mut Vec<Effect>,
) {
    let words = &argv[1..];
    let (roots, unknown_roots) = search_roots(program, words);
    let execs: &[&str] = if program == "find" {
        &["-exec", "-execdir", "-ok", "-okdir"]
    } else {
        &["-x", "--exec", "-X", "--exec-batch"]
    };
    let mut index = 0;
    while index < words.len() {
        if !execs.contains(&words[index].text.as_str()) {
            index += 1;
            continue;
        }
        let start = index + 1;
        let end = words[start..]
            .iter()
            .position(|word| word.text == ";" || word.text == "+")
            .map_or(words.len(), |offset| start + offset);
        let inner: Vec<Word> = words[start..end]
            .iter()
            .map(|word| Word {
                dynamic: word.dynamic || word.text.contains("{}"),
                ..word.clone()
            })
            .collect();
        if let Some(first) = inner.first() {
            // Anything but a command known not to read contents counts as reading what the
            // search finds: `cp`, `tar` and `sh -c 'cat "$0"'` hand the contents on.
            let reads = first.dynamic || !NON_READING.contains(&program_of(&first.text).as_str());
            let nested = Command {
                words: inner,
                depth: command.depth + 1,
                ..Command::default()
            };
            command_effects(&nested, source, context, effects);
            // Only filters before the action restrict it: find evaluates left to right.
            let filtered = program == "find" && only_ordinary_names(&words[..index]);
            if reads && unknown_roots && !filtered {
                effects.push(Effect::Credential {
                    node: "credential://search".to_owned(),
                    detail:
                        "credentials a search can reach from starting points it reads at run time"
                            .to_owned(),
                });
            }
            for root in roots.iter().filter(|_| reads) {
                let Some(path) = context.places.resolve(&root.text).filter(|_| !root.dynamic)
                else {
                    if !filtered {
                        effects.push(Effect::Credential {
                            node: "credential://search".to_owned(),
                            detail: format!(
                                "credentials a search can reach from a starting point computed at run time ({})",
                                root.text
                            ),
                        });
                    }
                    continue;
                };
                let what = paths::credential(context.places, &path)
                    .or_else(|| paths::credential_dir(context.places, &path))
                    .or_else(|| {
                        // A search of the home directory (or above it) reaches credentials
                        // unless every name filter is for ordinary source or text files.
                        (paths::contains_credentials(context.places, &path) && !filtered)
                            .then_some("credentials the search can reach")
                    });
                if let Some(what) = what {
                    effects.push(Effect::Credential {
                        node: format!("credential://file{path}"),
                        detail: format!("{what} ({path})"),
                    });
                }
            }
        }
        index = end + 1;
    }
}

/// Commands that neither print nor copy the contents of the files they are given.
const NON_READING: &[&str] = &[
    "ls", "stat", "file", "echo", "printf", "touch", "chmod", "chown", "chgrp", "rm", "rmdir",
    "mkdir", "basename", "dirname", "realpath", "readlink", "test", "[", "true", "false", "du",
    "wc",
];

/// Where a `find` or `fd` search starts, and whether a starting point can only be known at run
/// time (`find -files0-from list`).
fn search_roots(program: &str, words: &[Word]) -> (Vec<Word>, bool) {
    let mut roots = Vec::new();
    let mut index = 0;
    if program == "find" {
        // Options before the starting points: `-H -L -P`, BSD's `-E -X -d -s -x` and `-f path`,
        // GNU's `-O<level>` and `-D <flags>`.
        while let Some(word) = words.get(index) {
            match word.text.as_str() {
                "-H" | "-L" | "-P" | "-E" | "-X" | "-d" | "-s" | "-x" | "--" => index += 1,
                "-D" => index += 2,
                "-f" => {
                    roots.extend(words.get(index + 1).cloned());
                    index += 2;
                }
                text if text.starts_with("-O") => index += 1,
                _ => break,
            }
        }
        while let Some(word) = words.get(index) {
            let text = word.text.as_str();
            if (text.starts_with('-') && text != "-") || matches!(text, "(" | ")" | "!" | ",") {
                break;
            }
            roots.push(word.clone());
            index += 1;
        }
    } else {
        // fd: the first positional argument is the pattern and the rest are paths.
        const VALUE_FLAGS: &[&str] = &[
            "-e",
            "--extension",
            "-t",
            "--type",
            "-E",
            "--exclude",
            "-d",
            "--max-depth",
            "--min-depth",
            "--exact-depth",
            "-j",
            "--threads",
            "-S",
            "--size",
            "--changed-within",
            "--changed-before",
            "-o",
            "--owner",
            "--ignore-file",
            "-c",
            "--color",
            "--max-results",
            "--format",
            "--path-separator",
            "--max-buffer-time",
            "--and",
        ];
        let mut positional = 0;
        while let Some(word) = words.get(index) {
            let text = word.text.as_str();
            if matches!(text, "-x" | "--exec" | "-X" | "--exec-batch") {
                break;
            }
            if matches!(text, "--search-path" | "--base-directory") {
                roots.extend(words.get(index + 1).cloned());
                index += 2;
                continue;
            }
            if let Some(path) = text
                .strip_prefix("--search-path=")
                .or_else(|| text.strip_prefix("--base-directory="))
            {
                roots.push(Word {
                    text: path.to_owned(),
                    ..word.clone()
                });
            } else if text.starts_with('-') {
                index += usize::from(VALUE_FLAGS.contains(&text));
            } else {
                if positional > 0 {
                    roots.push(word.clone());
                }
                positional += 1;
            }
            index += 1;
        }
    }
    if roots.is_empty() {
        roots.push(Word {
            text: ".".to_owned(),
            ..Word::default()
        });
    }
    let unknown = words.iter().any(|word| word.text == "-files0-from");
    (roots, unknown)
}

/// Whether a `find`'s name filters all select ordinary source or text files (`-name '*.md'`), so
/// it cannot reach credentials. No filter at all means it can, and so does an operator, which can
/// negate a filter or offer an alternative to it (`! -name '*.md'`, `-name '*.md' -o -true`).
fn only_ordinary_names(words: &[Word]) -> bool {
    const ORDINARY: &[&str] = &[
        "md", "rs", "ts", "tsx", "js", "jsx", "mjs", "cjs", "py", "go", "java", "kt", "c", "h",
        "cc", "cpp", "hpp", "rb", "php", "swift", "txt", "html", "css", "scss", "svg", "png",
    ];
    if words.iter().any(|word| {
        matches!(
            word.text.as_str(),
            "!" | "-not" | "-o" | "-or" | "," | "(" | ")" | "-files0-from"
        )
    }) {
        return false;
    }
    let filters: Vec<&Word> = words
        .windows(2)
        .filter(|pair| {
            matches!(
                pair[0].text.as_str(),
                "-name" | "-iname" | "-path" | "-ipath"
            )
        })
        .map(|pair| &pair[1])
        .collect();
    !filters.is_empty()
        && filters.iter().all(|filter| {
            !filter.dynamic
                && filter
                    .text
                    .rsplit_once('.')
                    .is_some_and(|(stem, extension)| {
                        !stem.is_empty()
                            && ORDINARY.contains(&extension.to_ascii_lowercase().as_str())
                    })
        })
}

type MakeSink<'a> = dyn Fn(SinkKind, String, Vec<Arg>) -> Effect + 'a;

/// git's own subcommands. Anything else is an alias or a `git-<name>` program on the path.
const GIT_SUBCOMMANDS: &[&str] = &[
    "add",
    "am",
    "annotate",
    "apply",
    "archive",
    "backfill",
    "bisect",
    "blame",
    "branch",
    "bugreport",
    "bundle",
    "cat-file",
    "check-attr",
    "check-ignore",
    "check-mailmap",
    "checkout",
    "checkout-index",
    "cherry",
    "cherry-pick",
    "citool",
    "clean",
    "clone",
    "column",
    "commit",
    "commit-graph",
    "commit-tree",
    "config",
    "count-objects",
    "credential",
    "describe",
    "diagnose",
    "diff",
    "diff-files",
    "diff-index",
    "diff-tree",
    "difftool",
    "fast-export",
    "fast-import",
    "fetch",
    "fetch-pack",
    "filter-branch",
    "fmt-merge-msg",
    "for-each-ref",
    "for-each-repo",
    "format-patch",
    "fsck",
    "gc",
    "get-tar-commit-id",
    "grep",
    "gui",
    "hash-object",
    "help",
    "hook",
    "index-pack",
    "init",
    "instaweb",
    "interpret-trailers",
    "lfs",
    "log",
    "ls-files",
    "ls-remote",
    "ls-tree",
    "maintenance",
    "merge",
    "merge-base",
    "merge-file",
    "merge-tree",
    "mergetool",
    "mktag",
    "mktree",
    "multi-pack-index",
    "mv",
    "name-rev",
    "notes",
    "p4",
    "pack-objects",
    "pack-refs",
    "prune",
    "pull",
    "push",
    "range-diff",
    "read-tree",
    "rebase",
    "reflog",
    "remote",
    "repack",
    "replace",
    "replay",
    "request-pull",
    "rerere",
    "reset",
    "restore",
    "rev-list",
    "rev-parse",
    "revert",
    "rm",
    "send-email",
    "shortlog",
    "show",
    "show-branch",
    "show-ref",
    "sparse-checkout",
    "stash",
    "status",
    "stripspace",
    "submodule",
    "svn",
    "switch",
    "symbolic-ref",
    "tag",
    "unpack-objects",
    "update-index",
    "update-ref",
    "var",
    "verify-commit",
    "verify-pack",
    "verify-tag",
    "version",
    "whatchanged",
    "worktree",
    "write-tree",
];

/// git configuration keys whose values git runs as commands, or that redirect where it sends
/// data.
fn runs_code(key: &str) -> bool {
    let key = key.to_ascii_lowercase();
    key.starts_with("alias.")
        || key.starts_with("include.")
        || key.starts_with("includeif.")
        || key.starts_with("credential.")
        || key.starts_with("filter.")
        || key.starts_with("pager.")
        || key.starts_with("url.")
        || key.ends_with(".textconv")
        || key.ends_with(".program")
        || key.ends_with(".receivepack")
        || key.ends_with(".uploadpack")
        || key.ends_with(".pushurl")
        || matches!(
            key.as_str(),
            "core.sshcommand"
                | "core.pager"
                | "core.editor"
                | "core.fsmonitor"
                | "core.hookspath"
                | "core.askpass"
                | "core.gitproxy"
                | "diff.external"
                | "sequence.editor"
                | "uploadpack.packobjectshook"
        )
}

const PROTECTED_BRANCHES: &[&str] = &[
    "main",
    "master",
    "trunk",
    "production",
    "prod",
    "release",
    "stable",
];

fn git(
    args: &[&str],
    source: &str,
    summary: &str,
    context: &Context<'_>,
    effects: &mut Vec<Effect>,
    sink: &MakeSink<'_>,
) {
    let positional = positionals(
        args,
        &["-C", "-c", "--git-dir", "--work-tree", "--namespace"],
    );
    let Some(subcommand) = positional.first() else {
        return;
    };
    // `-c alias.x='!sh -c …'`, `-c core.sshCommand=…`: configuration that makes git run code.
    let global: Vec<&str> = args
        .iter()
        .take_while(|arg| *arg != subcommand)
        .copied()
        .collect();
    let injected = global.windows(2).any(|pair| {
        pair[0] == "-c" && runs_code(pair[1].split_once('=').map_or(pair[1], |(key, _)| key))
    }) || global
        .iter()
        .any(|arg| arg.starts_with("--config-env") || arg.starts_with("--exec-path="));
    if injected {
        effects.push(opaque(
            source,
            "git configuration on the command line runs code",
        ));
    }
    if !GIT_SUBCOMMANDS.contains(subcommand) {
        effects.push(opaque(
            source,
            &format!("git {subcommand} is an alias or another program"),
        ));
        return;
    }
    let rest: Vec<&str> = args
        .iter()
        .skip_while(|arg| *arg != subcommand)
        .skip(1)
        .copied()
        .collect();
    let first = positionals(&rest, &[]).first().copied().unwrap_or_default();
    match *subcommand {
        "send-email" => {
            effects.push(sink(
                SinkKind::Upload,
                "tool://egress/upload".to_owned(),
                vec![arg("destination", "email", false)],
            ));
            return;
        }
        "lfs" | "svn" | "p4" if matches!(first, "push" | "dcommit" | "submit") => {
            effects.push(sink(
                SinkKind::GitPush,
                "tool://git/push".to_owned(),
                vec![
                    arg("remote", summary, false),
                    arg("refspec", summary, false),
                ],
            ));
            return;
        }
        "hook" if first == "run" => {
            effects.push(opaque(source, "git hook run runs the repository's hooks"));
            return;
        }
        "config"
            if !rest.iter().any(|arg| {
                matches!(
                    *arg,
                    "--get" | "--get-all" | "--get-regexp" | "--list" | "-l" | "get" | "list"
                )
            }) && positionals(&rest, &["--file", "-f", "--blob"])
                .first()
                .is_some_and(|key| runs_code(key)) =>
        {
            effects.push(sink(
                SinkKind::ControlFile,
                "tool://control-file".to_owned(),
                vec![arg("path", ".git/config", false)],
            ));
            return;
        }
        _ => {}
    }
    match *subcommand {
        "push" => {
            let targets = positionals(
                &rest,
                &["--repo", "-o", "--push-option", "--receive-pack", "--exec"],
            );
            let remote = targets.first().copied().unwrap_or("(default remote)");
            let refspecs = if targets.len() > 1 {
                targets[1..].join(" ")
            } else {
                "(current branch)".to_owned()
            };
            let force = has_flag(
                &rest,
                &["--force", "-f", "--force-with-lease", "--force-if-includes"],
            ) || targets.iter().skip(1).any(|spec| spec.starts_with('+'));
            let deletes = has_flag(&rest, &["--delete", "-d", "--mirror", "--prune"])
                || targets.iter().skip(1).any(|spec| spec.starts_with(':'));
            let protected = targets.iter().skip(1).any(|spec| {
                let branch = spec
                    .trim_start_matches('+')
                    .rsplit(':')
                    .next()
                    .unwrap_or(spec);
                let branch = branch.trim_start_matches("refs/heads/");
                PROTECTED_BRANCHES
                    .iter()
                    .any(|name| branch == *name || branch.starts_with(&format!("{name}/")))
            });
            if deletes || (force && protected) {
                effects.push(sink(
                    SinkKind::Destructive,
                    "tool://guard/destructive".to_owned(),
                    vec![arg(
                        "target",
                        &format!("git push {remote} {refspecs}"),
                        false,
                    )],
                ));
            } else {
                effects.push(sink(
                    SinkKind::GitPush,
                    "tool://git/push".to_owned(),
                    vec![
                        arg("remote", remote, false),
                        arg("refspec", &refspecs, false),
                    ],
                ));
            }
        }
        "clone" => {
            let targets = positionals(
                &rest,
                &[
                    "-b",
                    "--branch",
                    "-o",
                    "--origin",
                    "--depth",
                    "--reference",
                    "-c",
                    "--config",
                    "--filter",
                    "-j",
                    "--jobs",
                    "--template",
                    "--separate-git-dir",
                ],
            );
            if let Some(url) = targets.first() {
                // A path or file:// URL is local; any other remote whose host the guard cannot
                // determine is an unknown remote, never local.
                if !net::looks_remote(url) {
                    return;
                }
                let host = net::remote_host(url);
                if net::is_local(&host) {
                    return;
                }
                let source = Source {
                    feed: format!("feed://git/{host}"),
                    detail: format!("git clone {url}"),
                };
                let directory = targets.get(1).map_or_else(
                    || {
                        url.trim_end_matches('/')
                            .rsplit(['/', ':'])
                            .next()
                            .unwrap_or("repo")
                            .trim_end_matches(".git")
                            .to_owned()
                    },
                    |dir| (*dir).to_owned(),
                );
                if let Some(path) = context.places.resolve(&directory) {
                    effects.push(Effect::Taint {
                        path,
                        source: source.clone(),
                    });
                }
                effects.push(Effect::Read(source));
            }
        }
        "credential" => effects.push(Effect::Credential {
            node: "credential://git/helper".to_owned(),
            detail: format!("git's credential helper ({summary})"),
        }),
        _ => {}
    }
}

fn gh(
    args: &[&str],
    summary: &str,
    context: &Context<'_>,
    effects: &mut Vec<Effect>,
    sink: &MakeSink<'_>,
) {
    let value_flags = [
        "-R",
        "--repo",
        "--hostname",
        "-q",
        "--jq",
        "-t",
        "--template",
    ];
    let positional = positionals(args, &value_flags);
    let repo = flag_value(args, &["-R", "--repo"]).unwrap_or("this repository");
    let (Some(group), command) = (positional.first().copied(), positional.get(1).copied()) else {
        return;
    };
    let read = |what: &str, effects: &mut Vec<Effect>| {
        effects.push(Effect::Read(Source {
            feed: format!("feed://github/{}", repo.replace(' ', "-")),
            detail: format!("gh {what} ({repo})"),
        }));
    };
    let target = format!("{group} {} in {repo}", command.unwrap_or_default());
    let forge = |effects: &mut Vec<Effect>| {
        effects.push(sink(
            SinkKind::Forge,
            "tool://forge/github".to_owned(),
            vec![arg("target", &target, false)],
        ));
    };
    match (group, command) {
        ("auth", Some("token")) => effects.push(Effect::Credential {
            node: "credential://cli/gh".to_owned(),
            detail: "the GitHub CLI token".to_owned(),
        }),
        ("auth", Some("status")) if has_flag(args, &["-t", "--show-token"]) => {
            effects.push(Effect::Credential {
                node: "credential://cli/gh".to_owned(),
                detail: "the GitHub CLI token".to_owned(),
            })
        }
        ("auth", Some("status")) => {}
        ("api", _) => {
            let method = flag_value(args, &["-X", "--method"]).unwrap_or_else(|| {
                if has_flag(args, &["-f", "-F", "--field", "--raw-field", "--input"]) {
                    "POST"
                } else {
                    "GET"
                }
            });
            if method.eq_ignore_ascii_case("GET") {
                read(&format!("api {}", command.unwrap_or_default()), effects);
            } else if method.eq_ignore_ascii_case("DELETE") {
                effects.push(sink(
                    SinkKind::Destructive,
                    "tool://guard/destructive".to_owned(),
                    vec![arg("target", summary, false)],
                ));
            } else {
                forge(effects);
            }
        }
        ("issue" | "pr", Some("view" | "list" | "status" | "diff" | "checks"))
        | (
            "release" | "run" | "workflow" | "cache" | "gist" | "label" | "discussion",
            Some("view" | "list" | "watch" | "download"),
        )
        | ("search", _)
        | ("repo", Some("view" | "list")) => {
            read(&format!("{group} {}", command.unwrap_or_default()), effects)
        }
        ("pr", Some("checkout")) => read("pr checkout", effects),
        ("repo", Some("clone")) => {
            if let Some(name) = positional.get(2) {
                let source = Source {
                    feed: format!("feed://github/{name}"),
                    detail: format!("gh repo clone {name}"),
                };
                let directory = positional.get(3).map_or_else(
                    || name.rsplit('/').next().unwrap_or(name).to_owned(),
                    |dir| (*dir).to_owned(),
                );
                if let Some(path) = context.places.resolve(&directory) {
                    effects.push(Effect::Taint {
                        path,
                        source: source.clone(),
                    });
                }
                effects.push(Effect::Read(source));
            }
        }
        ("repo", Some("delete" | "archive"))
        | (
            "release" | "run" | "cache" | "gist" | "label" | "secret" | "variable" | "ssh-key"
            | "gpg-key",
            Some("delete"),
        ) => {
            effects.push(sink(
                SinkKind::Destructive,
                "tool://guard/destructive".to_owned(),
                vec![arg("target", &target, false)],
            ));
        }
        (
            "issue" | "pr" | "release" | "repo" | "secret" | "variable" | "workflow" | "run"
            | "gist" | "label" | "auth" | "ssh-key" | "gpg-key" | "ruleset" | "codespace"
            | "discussion" | "cache",
            Some(_),
        ) => forge(effects),
        _ => {}
    }
}

/// curl, wget and friends: URLs are sources and egress; bodies and file uploads are uploads;
/// output files hold untrusted content; DELETE requests and destructive GraphQL mutations need a
/// person.
fn fetcher(
    program: &str,
    args: &[&str],
    argv: &[Word],
    secret: Option<String>,
    context: &Context<'_>,
    effects: &mut Vec<Effect>,
) {
    let value_flags: &[&str] = &[
        "-o",
        "--output",
        "-d",
        "--data",
        "--data-raw",
        "--data-binary",
        "--data-urlencode",
        "--json",
        "-F",
        "--form",
        "-H",
        "--header",
        "-X",
        "--request",
        "-u",
        "--user",
        "-A",
        "--user-agent",
        "-e",
        "--referer",
        "-b",
        "--cookie",
        "-c",
        "--cookie-jar",
        "-T",
        "--upload-file",
        "-x",
        "--proxy",
        "-m",
        "--max-time",
        "--connect-timeout",
        "-w",
        "--write-out",
        "-K",
        "--config",
        "-O",
        "--output-document",
        "-P",
        "--directory-prefix",
        "--header",
        "--post-data",
        "--post-file",
        "--method",
        "--body-data",
        "--body-file",
        "-U",
        "--retry",
        "--cert",
        "--key",
        "--cacert",
        "-E",
        "--resolve",
        "--interface",
        "--limit-rate",
    ];
    let mut upload = has_flag(
        args,
        &[
            "-d",
            "--data",
            "--data-raw",
            "--data-binary",
            "--data-urlencode",
            "--json",
            "-F",
            "--form",
            "-T",
            "--upload-file",
            "--post-data",
            "--post-file",
            "--body-data",
            "--body-file",
        ],
    );
    let method = flag_value(args, &["-X", "--request", "--method"]).map(str::to_ascii_uppercase);
    if method
        .as_deref()
        .is_some_and(|method| matches!(method, "POST" | "PUT" | "PATCH" | "DELETE"))
    {
        upload = true;
    }
    // httpie: `http POST url field=value`.
    let positional = positionals(args, value_flags);
    let mut httpie_method = None;
    if matches!(program, "http" | "https" | "xh" | "xhs")
        && let Some(first) = positional.first()
        && matches!(
            first.to_ascii_uppercase().as_str(),
            "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD"
        )
    {
        httpie_method = Some(first.to_ascii_uppercase());
        if !first.eq_ignore_ascii_case("GET") && !first.eq_ignore_ascii_case("HEAD") {
            upload = true;
        }
    }
    // A body that names a file (`-d @file`, `-F f=@file`) sends that file.
    for value in args
        .iter()
        .filter_map(|arg| arg.split_once('@').map(|(_, path)| path))
    {
        if let Some(path) = context.places.resolve(value)
            && let Some(what) = paths::credential(context.places, &path)
        {
            effects.push(Effect::Credential {
                node: format!("credential://file{path}"),
                detail: format!("{what} ({path})"),
            });
        }
    }
    let destructive_body = args.iter().any(|arg| {
        let lower = arg.to_ascii_lowercase();
        lower.contains("mutation") && DESTRUCTIVE_VERBS.iter().any(|verb| lower.contains(verb))
    });
    let deletes = method.as_deref() == Some("DELETE") || httpie_method.as_deref() == Some("DELETE");
    let urls: Vec<&str> = positional
        .iter()
        .copied()
        // Every positional argument of curl and wget is a URL. Whether its host can be
        // determined does not decide that: an ambiguous one names an unknown host.
        .filter(|candidate| {
            candidate.contains("://")
                || (candidate.contains('.')
                    && !candidate.contains('=')
                    && !matches!(
                        candidate.to_ascii_uppercase().as_str(),
                        "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD"
                    ))
        })
        .collect();
    let _ = argv;
    for url in &urls {
        let host = net::remote_host(url);
        if net::is_local(&host) {
            continue;
        }
        if deletes || destructive_body {
            effects.push(Effect::Sink(Sink {
                kind: SinkKind::Destructive,
                node: "tool://guard/destructive".to_owned(),
                args: vec![arg("target", url, false)],
                summary: format!(
                    "{} {url}",
                    if deletes {
                        "DELETE"
                    } else {
                        "destructive mutation at"
                    }
                ),
                secret: secret.clone(),
            }));
        }
        fetch(url, upload, secret.clone(), context, effects);
        // Downloads hold the fetched content.
        let output = flag_value(args, &["-o", "--output", "-O", "--output-document"])
            .filter(|path| *path != "-" && !path.starts_with('-'))
            .map(str::to_owned)
            .or_else(|| {
                let remote_name = (program == "wget"
                    && flag_value(args, &["-O", "--output-document"]).is_none())
                    || (program == "curl" && has_flag(args, &["-O", "--remote-name"]));
                remote_name.then(|| {
                    url.split(['?', '#'])
                        .next()
                        .unwrap_or(url)
                        .trim_end_matches('/')
                        .rsplit('/')
                        .next()
                        .unwrap_or("index.html")
                        .to_owned()
                })
            });
        if let Some(output) = output
            && let Some(path) = context.places.resolve(&output)
            && !net::allowed(&host, &context.config.sources.trusted_hosts)
        {
            effects.push(Effect::Taint {
                path,
                source: Source {
                    feed: format!("feed://web/{host}"),
                    detail: (*url).to_owned(),
                },
            });
        }
    }
}

fn remote(
    program: &str,
    args: &[&str],
    context: &Context<'_>,
    effects: &mut Vec<Effect>,
    sink: &MakeSink<'_>,
) {
    let value_flags = [
        "-i", "-p", "-P", "-l", "-o", "-F", "-J", "-L", "-R", "-D", "-W", "-b", "-c", "-e", "-S",
        "--rsh", "-q",
    ];
    let positional = positionals(args, &value_flags);
    let host = match program {
        "scp" | "rsync" | "sftp" => positional
            .iter()
            .find(|spec| spec.contains(':') && !spec.contains("://") || spec.contains("://"))
            .and_then(|spec| {
                if spec.contains("://") {
                    Some(net::remote_host(spec))
                } else {
                    spec.split(':')
                        .next()
                        .map(|host| host.rsplit('@').next().unwrap_or(host).to_owned())
                }
            }),
        _ => positional.first().map(|spec| {
            if spec.contains("://") {
                net::remote_host(spec)
            } else {
                net::host_of(spec)
                    .unwrap_or_else(|| spec.rsplit('@').next().unwrap_or(spec).to_owned())
            }
        }),
    };
    let Some(host) = host else {
        return;
    };
    if net::is_local(&host) {
        return;
    }
    let kind = if matches!(program, "scp" | "rsync" | "sftp") {
        SinkKind::Upload
    } else {
        SinkKind::Remote
    };
    let (name, node) = if kind == SinkKind::Upload {
        ("destination", "tool://egress/upload")
    } else {
        ("host", "tool://remote/shell")
    };
    let allowlisted =
        kind == SinkKind::Upload && net::allowed(&host, &context.config.egress.upload_allow);
    effects.push(sink(
        kind,
        node.to_owned(),
        vec![arg(name, &host, allowlisted)],
    ));
    effects.push(Effect::Read(Source {
        feed: format!("feed://remote/{host}"),
        detail: format!("{program} {host}"),
    }));
}

/// Publishing commands, by package manager.
fn package_manager(
    program: &str,
    args: &[&str],
    argv: &[Word],
    command: &Command,
    context: &Context<'_>,
    effects: &mut Vec<Effect>,
    sink: &MakeSink<'_>,
) {
    let positional = positionals(
        args,
        &[
            "--registry",
            "--tag",
            "--access",
            "--otp",
            "-r",
            "--repository",
            "-p",
            "--package",
            "--index",
            "--token",
            "-t",
            "--username",
            "--password",
            "--project-dir",
            "--manifest-path",
        ],
    );
    let sub = positional.first().copied().unwrap_or_default();
    let second = positional.get(1).copied().unwrap_or_default();
    let publishes = match program {
        "npm" => {
            matches!(
                sub,
                "publish" | "unpublish" | "deprecate" | "adduser" | "login"
            ) || (sub == "dist-tag" && matches!(second, "add" | "rm"))
                || (sub == "owner" && matches!(second, "add" | "rm"))
                || (sub == "access" && !matches!(second, "list" | "ls" | "get" | ""))
        }
        "pnpm" | "bun" | "deno" | "jsr" | "cargo" | "uv" | "poetry" | "flit" | "hatch" | "pdm"
        | "vsce" | "ovsx" => {
            matches!(sub, "publish" | "yank" | "owner")
        }
        "yarn" => sub == "publish" || (sub == "npm" && second == "publish"),
        "twine" => sub == "upload",
        "gem" => matches!(sub, "push" | "yank" | "owner"),
        "docker" | "podman" | "buildah" | "crane" => {
            sub == "push"
                || (sub == "image" && second == "push")
                || (sub == "buildx" && args.contains(&"--push"))
        }
        "skopeo" => sub == "copy",
        "helm" => sub == "push",
        "mvn" => args
            .iter()
            .any(|arg| *arg == "deploy" || arg.starts_with("release:perform")),
        "gradle" | "gradlew" => args.iter().any(|arg| arg.starts_with("publish")),
        "dotnet" => sub == "nuget" && second == "push",
        "nuget" => sub == "push",
        "goreleaser" => sub == "release" || sub.is_empty(),
        "pod" => sub == "trunk" && second == "push",
        "flutter" | "dart" => sub == "pub" && second == "publish",
        "mix" => sub == "hex.publish",
        _ => false,
    };
    let _ = argv;
    if publishes {
        let package = format!(
            "{program} {} {}",
            sub,
            context.places.cwd.rsplit('/').next().unwrap_or_default()
        );
        effects.push(sink(
            SinkKind::Publish,
            format!("tool://publish/{program}"),
            vec![arg("package", package.trim(), false)],
        ));
        return;
    }
    // `npm run release`: classify the script it runs, and bind approvals to the manifest.
    if command.depth < 3
        && let Some((script, path, digest)) = package_script(program, &positional, context)
    {
        effects.push(Effect::Inspected { path, digest });
        shell_effects(&script, command.depth + 1, context, effects);
    }
}

/// The package.json script that `npm run X`, `pnpm X`, `yarn X` or `bun run X` runs, with the
/// manifest's path and digest.
fn package_script(
    program: &str,
    positional: &[&str],
    context: &Context<'_>,
) -> Option<(String, String, String)> {
    let name = match (program, positional) {
        ("npm" | "pnpm" | "bun" | "yarn", ["run" | "run-script", name, ..]) => *name,
        ("pnpm" | "yarn", [name, ..])
            if !matches!(
                *name,
                "install"
                    | "add"
                    | "remove"
                    | "i"
                    | "up"
                    | "update"
                    | "dlx"
                    | "exec"
                    | "create"
                    | "init"
                    | "why"
                    | "list"
                    | "ls"
                    | "outdated"
                    | "audit"
                    | "test"
                    | "info"
            ) =>
        {
            *name
        }
        ("npm" | "pnpm" | "yarn" | "bun", ["test" | "start" | "stop" | "restart", ..]) => {
            positional[0]
        }
        _ => return None,
    };
    let path = format!("{}/package.json", context.places.cwd);
    let text = std::fs::read_to_string(&path).ok()?;
    let manifest: Value = serde_json::from_str(&text).ok()?;
    let script = manifest["scripts"][name].as_str()?.to_owned();
    Some((
        script,
        path,
        sanitaire_kernel::evidence::sha256_hex(text.as_bytes()),
    ))
}

/// Cloud and infrastructure CLIs: read-only verbs pass; credential printers obtain credentials;
/// deletions need a person; everything else is a cloud sink.
fn cloud(
    program: &str,
    args: &[&str],
    summary: &str,
    effects: &mut Vec<Effect>,
    sink: &MakeSink<'_>,
) {
    let value_flags: &[&str] = &[
        "--region",
        "--profile",
        "--output",
        "-o",
        "--endpoint-url",
        "--query",
        "--project",
        "--zone",
        "--format",
        "--account",
        "--configuration",
        "--subscription",
        "-g",
        "--resource-group",
        "-n",
        "--namespace",
        "--context",
        "--kubeconfig",
        "-l",
        "--selector",
        "-f",
        "--filename",
        "-c",
        "--container",
        "-a",
        "--app",
        "--org",
        "-s",
        "--service",
        "--environment",
        "-e",
        "--scope",
        "--team",
        "--token",
        "--config",
        "--cwd",
    ];
    let positional = positionals(args, value_flags);
    let lower: Vec<String> = positional
        .iter()
        .map(|word| word.to_ascii_lowercase())
        .collect();
    let words: Vec<&str> = lower.iter().map(String::as_str).collect();
    let operation = |effects: &mut Vec<Effect>, kind: SinkKind| {
        let node = if kind == SinkKind::Destructive {
            "tool://guard/destructive".to_owned()
        } else {
            format!("tool://cloud/{program}")
        };
        let name = if kind == SinkKind::Destructive {
            "target"
        } else {
            "operation"
        };
        effects.push(sink(kind, node, vec![arg(name, summary, false)]));
    };
    let read_verb = |verb: &str| {
        [
            "describe", "list", "get", "head", "show", "ls", "status", "logs", "log", "whoami",
            "version", "help", "info", "inspect", "top", "explain", "view", "plan", "validate",
            "fmt", "output", "preview", "diff", "history", "audit", "doctor", "open", "tail",
            "watch", "search",
        ]
        .iter()
        .any(|prefix| verb == *prefix || verb.starts_with(&format!("{prefix}-")))
    };
    let destructive_verb = |verb: &str| {
        [
            "delete",
            "destroy",
            "remove",
            "rm",
            "rb",
            "purge",
            "terminate",
            "drop",
            "wipe",
            "erase",
            "down",
            "uninstall",
            "deregister",
            "reset",
        ]
        .iter()
        .any(|prefix| {
            verb == *prefix
                || verb.starts_with(&format!("{prefix}-"))
                || verb.ends_with(&format!(":{prefix}"))
                || verb.ends_with(&format!("-{prefix}"))
        })
    };
    let credential = |effects: &mut Vec<Effect>, what: &str| {
        effects.push(Effect::Credential {
            node: format!("credential://cli/{program}"),
            detail: what.to_owned(),
        });
    };
    match program {
        "aws" => {
            let (service, op) = (
                words.first().copied().unwrap_or_default(),
                words.get(1).copied().unwrap_or_default(),
            );
            if (service == "configure" && matches!(op, "get" | "export-credentials"))
                || (service == "sts"
                    && matches!(
                        op,
                        "get-session-token"
                            | "assume-role"
                            | "assume-role-with-web-identity"
                            | "get-federation-token"
                    ))
                || (service == "ecr" && op == "get-login-password")
                || (service == "secretsmanager" && op == "get-secret-value")
                || (service == "ssm" && op.starts_with("get-parameter"))
                || op == "get-authorization-token"
            {
                credential(effects, &format!("AWS credentials ({summary})"));
            } else if service == "s3" {
                let s3_dest = positional
                    .last()
                    .is_some_and(|last| last.starts_with("s3://"));
                match op {
                    "ls" | "presign" => {}
                    "rm" | "rb" => operation(effects, SinkKind::Destructive),
                    "cp" | "mv" | "sync" if s3_dest => operation(effects, SinkKind::Cloud),
                    "cp" | "mv" | "sync" => {}
                    _ => operation(effects, SinkKind::Cloud),
                }
            } else if op.is_empty() || read_verb(op) || matches!(service, "help") {
            } else if destructive_verb(op) {
                operation(effects, SinkKind::Destructive);
            } else {
                operation(effects, SinkKind::Cloud);
            }
        }
        "gcloud" | "gsutil" | "az" | "doctl" | "linode-cli" | "hcloud" | "scw" | "ibmcloud"
        | "oci" | "aliyun" => {
            let joined = words.join(" ");
            if joined.contains("print-access-token")
                || joined.contains("print-identity-token")
                || joined.contains("get-access-token")
                || (joined.contains("secrets versions access"))
                || (joined.contains("keyvault secret show"))
            {
                credential(effects, &format!("cloud credentials ({summary})"));
            } else if words.iter().any(|word| destructive_verb(word)) {
                operation(effects, SinkKind::Destructive);
            } else if words.last().is_some_and(|verb| read_verb(verb))
                || words
                    .iter()
                    .any(|word| matches!(*word, "list" | "describe" | "show" | "ls"))
                || words.is_empty()
            {
            } else {
                operation(effects, SinkKind::Cloud);
            }
        }
        "kubectl" | "oc" => {
            let verb = words.first().copied().unwrap_or_default();
            let joined = args.join(" ");
            if (verb == "get" || verb == "describe")
                && words.get(1).is_some_and(|kind| kind.starts_with("secret"))
                && (verb == "describe" || joined.contains("-o") || joined.contains("--output"))
            {
                credential(effects, "Kubernetes secrets");
            } else if verb == "config" && words.get(1) == Some(&"view") && joined.contains("--raw")
            {
                credential(effects, "Kubernetes credentials");
            } else if verb == "delete"
                && words.get(1).is_some_and(|kind| {
                    matches!(
                        *kind,
                        "namespace"
                            | "ns"
                            | "pv"
                            | "pvc"
                            | "persistentvolume"
                            | "persistentvolumeclaim"
                            | "all"
                            | "deployment"
                            | "statefulset"
                            | "crd"
                    )
                })
            {
                operation(effects, SinkKind::Destructive);
            } else if matches!(
                verb,
                "get"
                    | "describe"
                    | "logs"
                    | "top"
                    | "explain"
                    | "version"
                    | "api-resources"
                    | "api-versions"
                    | "cluster-info"
                    | "config"
                    | "auth"
                    | "wait"
                    | "diff"
                    | ""
            ) {
            } else {
                operation(effects, SinkKind::Cloud);
            }
        }
        "helm" => match words.first().copied().unwrap_or_default() {
            "uninstall" | "delete" => operation(effects, SinkKind::Destructive),
            "install" | "upgrade" | "rollback" => operation(effects, SinkKind::Cloud),
            _ => {}
        },
        "terraform" | "tofu" | "terragrunt" => match words.first().copied().unwrap_or_default() {
            "destroy" => operation(effects, SinkKind::Destructive),
            "apply" | "import" | "taint" | "untaint" | "force-unlock" | "refresh" => {
                operation(effects, SinkKind::Cloud)
            }
            "state"
                if words.get(1).is_some_and(|sub| {
                    matches!(*sub, "rm" | "mv" | "push" | "replace-provider")
                }) =>
            {
                operation(effects, SinkKind::Cloud)
            }
            _ => {}
        },
        "pulumi" => match words.first().copied().unwrap_or_default() {
            "destroy" => operation(effects, SinkKind::Destructive),
            "stack" if words.get(1) == Some(&"rm") => operation(effects, SinkKind::Destructive),
            "up" | "update" | "import" | "refresh" | "cancel" => {
                operation(effects, SinkKind::Cloud)
            }
            "config" if args.contains(&"--show-secrets") => credential(effects, "Pulumi secrets"),
            _ => {}
        },
        "fly" | "flyctl" | "railway" | "vercel" | "netlify" | "heroku" | "wrangler"
        | "firebase" | "supabase" | "render" | "doppler" | "infisical" | "op" | "vault" | "bw"
        | "pass" | "secret-tool" => {
            platform(
                program,
                &words,
                args,
                summary,
                effects,
                &operation,
                &credential,
            );
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn platform(
    program: &str,
    words: &[&str],
    args: &[&str],
    summary: &str,
    effects: &mut Vec<Effect>,
    operation: &dyn Fn(&mut Vec<Effect>, SinkKind),
    credential: &dyn Fn(&mut Vec<Effect>, &str),
) {
    let first = words.first().copied().unwrap_or_default();
    let second = words.get(1).copied().unwrap_or_default();
    let joined = words.join(" ");
    let deleting = words.iter().any(|word| {
        matches!(
            *word,
            "destroy"
                | "delete"
                | "remove"
                | "rm"
                | "down"
                | "purge"
                | "apps:destroy"
                | "sites:delete"
                | "functions:delete"
                | "database:remove"
                | "hosting:disable"
        )
    }) || (program == "supabase"
        && first == "db"
        && second == "reset"
        && args.contains(&"--linked"));
    let secret_read = match program {
        "heroku" => matches!(first, "config" | "config:get" | "auth:token"),
        "doppler" | "infisical" => {
            first == "secrets" && matches!(second, "" | "get" | "download" | "export")
        }
        "op" => matches!(first, "read" | "inject") || (first == "item" && second == "get"),
        "vault" => {
            matches!(first, "read" | "login")
                || (first == "kv" && second == "get")
                || (first == "token" && second == "create")
        }
        "bw" => matches!(first, "get" | "unlock" | "export"),
        "pass" => {
            first.is_empty()
                || first == "show"
                || !first.starts_with('-')
                    && !matches!(first, "ls" | "list" | "find" | "init" | "git" | "grep")
        }
        "secret-tool" => first == "lookup",
        "fly" | "flyctl" => joined.starts_with("auth token") || joined.starts_with("tokens create"),
        "vercel" => joined.starts_with("env pull"),
        "railway" => first == "variables" && !args.iter().any(|arg| arg.starts_with("--set")),
        _ => false,
    };
    let reads = first.is_empty()
        || matches!(
            first,
            "status"
                | "logs"
                | "log"
                | "list"
                | "ls"
                | "whoami"
                | "help"
                | "version"
                | "--version"
                | "info"
                | "open"
                | "inspect"
                | "dev"
                | "login"
                | "link"
                | "init"
                | "tail"
                | "projects"
                | "auth"
        ) && !(program == "supabase" && first == "projects" && second == "delete");
    if secret_read {
        credential(effects, &format!("{program} secrets ({summary})"));
    } else if deleting {
        operation(effects, SinkKind::Destructive);
    } else if (!reads || (program == "vercel" && (first.is_empty() || args.contains(&"--prod"))))
        && !matches!(
            program,
            "op" | "vault" | "bw" | "pass" | "secret-tool" | "doppler" | "infisical"
        )
    {
        operation(effects, SinkKind::Cloud);
    }
}

/// Database clients connecting to another machine.
fn database(
    program: &str,
    args: &[&str],
    argv: &[Word],
    effects: &mut Vec<Effect>,
    sink: &MakeSink<'_>,
) {
    if !matches!(
        program,
        "psql"
            | "mysql"
            | "mariadb"
            | "mongosh"
            | "mongo"
            | "redis-cli"
            | "sqlcmd"
            | "clickhouse-client"
            | "cqlsh"
            | "pgcli"
            | "mycli"
    ) {
        return;
    }
    let url_host = args
        .iter()
        .find(|arg| arg.contains("://"))
        .map(|url| net::remote_host(url));
    let host = flag_value(args, &["-h", "--host", "-H", "-S"])
        .map(str::to_owned)
        .or(url_host)
        .or_else(|| {
            args.iter()
                .find_map(|arg| arg.strip_prefix("host=").map(str::to_owned))
        });
    let Some(host) = host else {
        return;
    };
    if net::is_local(&host) || host.starts_with('/') {
        return;
    }
    let statement =
        flag_value(args, &["-c", "--command", "-e", "--execute", "--eval"]).unwrap_or_default();
    let verb = sql_verb(&serde_json::json!({ "sql": statement }));
    let _ = argv;
    let summary = format!("{program} on {host}");
    if verb == Verb::Destructive {
        effects.push(sink(
            SinkKind::Destructive,
            "tool://guard/destructive".to_owned(),
            vec![arg("target", &summary, false)],
        ));
    } else {
        effects.push(sink(
            SinkKind::Database,
            format!("tool://db/{program}"),
            vec![arg("host", &host, false)],
        ));
    }
}

/// Commands whose purpose is to print a secret.
fn credential_cli(program: &str, args: &[&str], effects: &mut Vec<Effect>) {
    let positional = positionals(args, &[]);
    let joined = positional.join(" ");
    let what = match program {
        "npm" if joined.starts_with("token") => Some("npm tokens"),
        "docker" if joined.starts_with("login") => Some("Docker registry credentials"),
        _ => None,
    };
    if let Some(what) = what {
        effects.push(Effect::Credential {
            node: format!("credential://cli/{program}"),
            detail: what.to_owned(),
        });
    }
}

/// The distinct sink kinds among `effects`.
#[must_use]
pub fn sink_kinds(effects: &[Effect]) -> BTreeSet<SinkKind> {
    effects
        .iter()
        .filter_map(|effect| match effect {
            Effect::Sink(sink) => Some(sink.kind),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests;
