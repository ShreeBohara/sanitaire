//! Commands that settings run by themselves when somebody opens the repository: rule SAN205.
//!
//! Claude Code, Gemini CLI, Cursor, Grok Build, GitHub Copilot, VS Code and dev containers do so
//! without a question, or after a general one about trust in the folder. That is how the AI Hulud
//! worm got from one computer to the next in December 2026. Many honest projects have such commands
//! too, so a finding shows the command, and is only as bad as an attack if there is a [sign](signs)
//! of one. `docs/scan.md` has the sources.

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    config::{self, ConfigKind},
    follow::Repo,
    json::{Json, Lines, Value},
    report::{Finding, Note, Severity},
    shown::{self, name},
    signs::{self, Place, When},
};

/// What these products ask before anything here runs.
const TRUSTED: &str = "once the folder is trusted";

/// The same for the tasks of VS Code, which asks a second question, once for all folders.
const ALLOWED: &str = "once it is trusted and automatic tasks are allowed";

/// Settings of Claude Code with a command, and whether that prints a credential.
const CLAUDE_COMMANDS: &[(&str, bool)] = &[
    ("statusLine", false),
    ("fileSuggestion", false),
    ("apiKeyHelper", true),
    ("otelHeadersHelper", true),
    ("awsAuthRefresh", false),
    ("awsCredentialExport", true),
    ("gcpAuthRefresh", false),
];

const CONTAINER_COMMANDS: &[(&str, When)] = &[
    ("initializeCommand", When::Opening),
    ("onCreateCommand", When::InContainer),
    ("updateContentCommand", When::InContainer),
    ("postCreateCommand", When::InContainer),
    ("postStartCommand", When::InContainer),
    ("postAttachCommand", When::InContainer),
];

/// A command, for all systems or for one.
#[derive(Debug, PartialEq, Eq)]
struct Launch {
    system: Option<&'static str>,
    windows: bool,
    /// Whether it prints a credential.
    is_helper: bool,
    text: String,
}

impl Launch {
    fn everywhere(text: String) -> Self {
        Self {
            system: None,
            windows: false,
            is_helper: false,
            text,
        }
    }
}

/// The MCP servers in an `.mcp.json` that Claude Code's settings beside it approve.
#[derive(Debug, Default)]
struct Approvals {
    /// The settings file.
    file: String,
    all: bool,
    names: BTreeSet<String>,
    rejected: BTreeSet<String>,
}

/// A settings file.
struct File<'f> {
    path: &'f str,
    lines: Lines,
    /// The directory that the settings are for.
    directory: String,
    /// The messages about it so far. The same command for the same event is reported once.
    seen: BTreeSet<String>,
}

/// The search for commands in all settings of a repository.
pub struct Startup<'r> {
    repo: &'r Repo,
    approvals: BTreeMap<String, Approvals>,
    /// The commands that run by themselves.
    pub findings: Vec<Finding>,
    /// What runs later.
    pub notes: Vec<Note>,
}

/// The text of a string. VS Code also takes `{"value": …, "quoting": …}` and lists of parts.
fn plain(value: &Json) -> String {
    match &value.value {
        Value::Text(text) => text.clone(),
        Value::List(items) => items.iter().map(plain).collect::<Vec<_>>().join(" "),
        Value::Object(_) => value.get("value").map(plain).unwrap_or_default(),
        Value::True | Value::Other => String::new(),
    }
}

/// Words as one line that a shell reads as the same words.
fn line(words: &[Json]) -> String {
    let quoted = words.iter().map(|word| {
        let word = plain(word);
        let safe = |c: char| c.is_alphanumeric() || "-_./=:@%+,~${}".contains(c);
        if !word.is_empty() && word.chars().all(safe) {
            word
        } else {
            format!("'{}'", word.replace('\'', r"'\''"))
        }
    });
    quoted.collect::<Vec<_>>().join(" ")
}

/// The command of a hook, task or server, with its arguments, for each system that has its own.
fn launches(entry: &Json) -> Vec<Launch> {
    const KEYS: &[(&str, Option<&str>)] = &[
        ("command", None),
        ("exec", None),
        ("bash", None),
        ("linux", Some("Linux")),
        ("osx", Some("macOS")),
        ("windows", Some("Windows")),
        ("powershell", Some("Windows")),
    ];
    let shell = entry.text_of("shell").unwrap_or_default();
    let mut found: Vec<Launch> = Vec::new();
    for (key, system) in KEYS {
        let Some(own) = entry.get(key) else { continue };
        // In VS Code, a system has an object that replaces some of the task's fields.
        let is_object = system.is_some() && !own.entries().is_empty();
        let part = |name| {
            let replaced = own.get(name).filter(|_| is_object);
            replaced.or_else(|| entry.get(name))
        };
        let command = if is_object {
            part("command")
        } else {
            Some(own)
        };
        let args = part("args").map(Json::items).unwrap_or_default();
        let mut text = command.map(plain).unwrap_or_default();
        if !args.is_empty() {
            text = format!("{text} {}", line(args));
        }
        if !text.trim().is_empty() && !found.iter().any(|launch| launch.text == text) {
            found.push(Launch {
                system: *system,
                windows: *system == Some("Windows") || shell.eq_ignore_ascii_case("powershell"),
                is_helper: false,
                text,
            });
        }
    }
    found
}

/// A hook of any agent, with its event and matcher.
struct Hook<'j> {
    event: &'j str,
    matcher: Option<&'j str>,
    at: usize,
    launches: Vec<Launch>,
}

impl Hook<'_> {
    /// When an agent runs it as it is started, in words. None if that is only later.
    fn opening(&self) -> Option<&'static str> {
        // `clear` and `compact` are for a session that runs already.
        let later = |matcher: &str| {
            let mut names = matcher.split(['|', ',']).map(str::trim);
            names.all(|name| ["clear", "compact"].contains(&name))
        };
        if self.matcher.is_some_and(later) {
            return None;
        }
        match self.event.to_ascii_lowercase().as_str() {
            "sessionstart" => Some("when a session starts"),
            "instructionsloaded" => Some("when it loads its instructions"),
            "workspaceopen" => Some("when the folder is opened"),
            _ => None,
        }
    }
}

/// The hooks in `settings`. Agents nest them differently, so this takes any nesting.
fn hooks(settings: &Json) -> Vec<Hook<'_>> {
    let mut found = Vec::new();
    for (event, groups) in settings.get("hooks").into_iter().flat_map(Json::entries) {
        let mut open = vec![(groups, None)];
        while let Some((entry, matcher)) = open.pop() {
            let matcher = entry.text_of("matcher").or(matcher);
            open.extend(entry.items().iter().rev().map(|item| (item, matcher)));
            open.extend(entry.get("hooks").map(|inner| (inner, matcher)));
            let launches = launches(entry);
            if !launches.is_empty() {
                found.push(Hook {
                    event,
                    matcher,
                    at: entry.at,
                    launches,
                });
            }
        }
    }
    found
}

/// `a`, `a and b`, `a, b and c`.
fn list(items: impl IntoIterator<Item = String>) -> String {
    let mut items = items.into_iter().collect::<Vec<_>>();
    match items.pop() {
        Some(last) if !items.is_empty() => format!("{} and {last}", items.join(", ")),
        last => last.unwrap_or_default(),
    }
}

/// The name of a task, by which others depend on it.
fn label(task: &Json) -> String {
    let own = task.text_of("label").or_else(|| task.text_of("taskName"));
    let kind = task.text_of("type").unwrap_or("task");
    match (own, task.text_of("script")) {
        (Some(own), _) => own.to_owned(),
        (None, Some(script)) => format!("{kind}: {script}"),
        (None, None) => kind.to_owned(),
    }
}

/// What a task without a command runs, if VS Code or an extension has the command.
fn known_task(task: &Json) -> Option<String> {
    const OTHER: &[&str] = &[
        "type",
        "label",
        "group",
        "detail",
        "dependsOn",
        "dependsOrder",
        "runOptions",
        "presentation",
        "problemMatcher",
    ];
    let kind = task.text_of("type")?;
    match kind {
        "shell" | "process" => None,
        "npm" => {
            let script = task.text_of("script").unwrap_or_default();
            Some(format!("npm run {script}"))
        }
        _ => {
            let details = task.entries().iter();
            let details = details.filter(|(key, _)| !OTHER.contains(&key.as_str()));
            let details = details.map(|(_, value)| plain(value));
            let details = details.filter(|text| !text.is_empty()).collect::<Vec<_>>();
            Some(format!("{kind}: {}", details.join(" ")))
        }
    }
}

/// The names in `dependsOn`: a name, a task by its type, or a list of these.
fn names(wanted: &Json) -> Vec<String> {
    match &wanted.value {
        Value::Text(text) => vec![text.clone()],
        Value::List(items) => items.iter().flat_map(names).collect(),
        Value::Object(_) => vec![label(wanted)],
        Value::True | Value::Other => Vec::new(),
    }
}

/// When VS Code runs a task by itself, if it does. It asks about trust in the folder, and once for
/// all folders whether tasks may start by themselves.
fn runs_itself(task: &Json) -> Option<&'static str> {
    let options = task.get("runOptions");
    let on = options.and_then(|options| options.text_of("runOn"));
    match on?.to_ascii_lowercase().as_str() {
        "folderopen" => Some("when the folder is opened"),
        "worktreecreated" => Some("when a Git worktree is created"),
        _ => None,
    }
}

/// Whether nobody sees a task: neither in the list of tasks nor, while it runs, on the screen.
fn is_hidden(task: &Json) -> bool {
    let presentation = task.get("presentation");
    let reveal = presentation.and_then(|presentation| presentation.text_of("reveal"));
    task.is_true("hide") && reveal.is_some_and(|reveal| reveal.eq_ignore_ascii_case("never"))
}

impl<'r> Startup<'r> {
    /// Starts a search in the files of `repo`.
    #[must_use]
    pub fn new(repo: &'r Repo) -> Self {
        Self {
            repo,
            approvals: BTreeMap::new(),
            findings: Vec::new(),
            notes: Vec::new(),
        }
    }

    /// Searches one file. `tracked` says whether it is under version control: personal settings
    /// that are not come from the person who opens the repository. Claude Code's settings have to
    /// come before the `.mcp.json` beside them. Returns why the file could not be read, if so.
    pub fn analyze(
        &mut self,
        path: &str,
        text: &str,
        kind: ConfigKind,
        tracked: impl FnOnce() -> bool,
    ) -> Option<String> {
        let personal = matches!(
            kind,
            ConfigKind::ClaudeSettings { local: true } | ConfigKind::Copilot { local: true }
        );
        if kind == ConfigKind::PackageJson || (personal && !tracked()) {
            return None;
        }
        let file = &mut File {
            path,
            lines: Lines::new(text),
            directory: config::project(path),
            seen: BTreeSet::new(),
        };
        if kind == ConfigKind::CursorRule {
            self.rule(file, text);
        } else {
            let settings = match Json::parse(text) {
                Ok(settings) => settings,
                Err(message) => return Some(message),
            };
            match kind {
                ConfigKind::ClaudeSettings { .. } => self.claude(file, &settings),
                ConfigKind::Gemini => self.gemini(file, &settings),
                ConfigKind::CursorHooks => {
                    let asked = "by default without a question";
                    self.hooks(file, &settings, "Cursor", asked);
                }
                ConfigKind::GrokHooks => self.hooks(file, &settings, "Grok Build", TRUSTED),
                ConfigKind::Copilot { .. } => {
                    self.hooks(file, &settings, "GitHub Copilot", TRUSTED);
                }
                ConfigKind::Mcp => self.mcp(file, &settings),
                ConfigKind::Tasks => self.tasks(file, &settings),
                ConfigKind::Workspace => {
                    if let Some(tasks) = settings.get("tasks") {
                        self.tasks(file, tasks);
                    }
                }
                ConfigKind::DevContainer => self.container(file, &settings),
                ConfigKind::CursorRule | ConfigKind::PackageJson => {}
            }
        }
        self.repo.is_spent().then(|| {
            "reading the commands in all settings takes more work than one scan does".to_owned()
        })
    }

    /// Reports a command that runs by itself, or that shows signs of an attack. `what` says who
    /// runs it when, and `known` is a sign that its settings show.
    fn report(
        &mut self,
        file: &mut File<'_>,
        at: usize,
        what: &str,
        when: When,
        launches: &[Launch],
        known: Option<&str>,
    ) {
        let mut signs = known.map(ToOwned::to_owned).into_iter().collect();
        for launch in launches {
            // It is read in several ways.
            if !self.repo.spend(256 + what.len() + 64 * launch.text.len()) {
                return;
            }
            let place = Place {
                repo: self.repo,
                directory: &file.directory,
                windows: launch.windows,
                when,
            };
            BTreeSet::append(&mut signs, &mut signs::find(&launch.text, &place));
        }
        if launches.is_empty() || (when != When::Opening && signs.is_empty()) {
            return;
        }
        let severity = if signs.is_empty() {
            Severity::Medium
        } else {
            Severity::High
        };
        let verdict = signs.iter().map(|sign| format!(". It {sign}"));
        let verdict = verdict.collect::<String>();
        let commands = launches.iter().map(|launch| {
            let system = launch.system.map(|system| format!("on {system} "));
            let command = shown::command(&launch.text, launch.is_helper);
            format!("{}{command}", system.unwrap_or_default())
        });
        let commands = commands.collect::<Vec<_>>().join(", ");
        let message = format!("{what}{verdict}: {commands}.");
        if file.seen.insert(message.clone()) {
            let location = file.lines.locate(file.path, at);
            let finding = Finding::new("SAN205", message, location, Vec::new());
            self.findings.push(finding.with_severity(severity));
        }
    }

    /// The hooks of an agent. `asked` says what it asks before it runs them.
    fn hooks(&mut self, file: &mut File<'_>, settings: &Json, product: &str, asked: &str) {
        let mut later: BTreeMap<String, usize> = BTreeMap::new();
        for hook in hooks(settings) {
            if let Some(moment) = hook.opening() {
                let what = format!("{product} runs this hook {moment}, {asked}");
                self.report(file, hook.at, &what, When::Opening, &hook.launches, None);
            } else {
                let event = format!("`{}`", name(hook.event));
                let what = format!("{product} runs this hook at {event}");
                self.report(file, hook.at, &what, When::Later, &hook.launches, None);
                *later.entry(event).or_default() += 1;
            }
        }
        if later.is_empty() {
            return;
        }
        let (hooks, them) = match later.values().sum::<usize>() {
            1 => ("a hook".to_owned(), "It was"),
            count => (format!("{count} hooks"), "They were"),
        };
        let more = later.len().saturating_sub(10);
        let events = later.into_keys().take(10);
        let events = events.chain((more > 0).then(|| format!("{more} more events")));
        let at = settings.get("hooks").map_or(0, |hooks| hooks.at);
        self.notes.push(Note {
            location: file.lines.locate(file.path, at),
            message: format!(
                "{product} runs {hooks} from this file later in a session, without a question, at \
                 {}. {them} only searched for signs of an attack",
                list(events)
            ),
        });
    }

    fn claude(&mut self, file: &mut File<'_>, settings: &Json) {
        self.hooks(file, settings, "Claude Code", TRUSTED);
        for (key, is_helper) in CLAUDE_COMMANDS {
            let Some(entry) = settings.get(key) else {
                continue;
            };
            let text = plain(entry.get("command").unwrap_or(entry));
            if !text.is_empty() {
                let what = format!("Claude Code runs the command in `{key}` by itself, {TRUSTED}");
                let launch = Launch {
                    is_helper: *is_helper,
                    ..Launch::everywhere(text)
                };
                self.report(file, entry.at, &what, When::Opening, &[launch], None);
            }
        }
        let names = |key| {
            let list = settings.get(key).map(Json::items).unwrap_or_default();
            let names = list.iter().filter_map(Json::text).map(ToOwned::to_owned);
            names.collect::<BTreeSet<_>>()
        };
        let all = settings.is_true("enableAllProjectMcpServers");
        let some = names("enabledMcpjsonServers");
        let approvals = self.approvals.entry(file.directory.clone()).or_default();
        if all || !some.is_empty() {
            file.path.clone_into(&mut approvals.file);
        }
        approvals.all |= all;
        approvals.names.extend(some);
        approvals.rejected.extend(names("disabledMcpjsonServers"));
    }

    fn gemini(&mut self, file: &mut File<'_>, settings: &Json) {
        self.hooks(file, settings, "Gemini CLI", TRUSTED);
        for (group, key, moment, when) in [
            ("tools", "discoveryCommand", "when it starts", When::Opening),
            ("mcp", "serverCommand", "when it starts", When::Opening),
            ("tools", "callCommand", "for its tools", When::Later),
        ] {
            if let Some(entry) = settings.get(group).and_then(|group| group.get(key)) {
                let what =
                    format!("Gemini CLI runs the command in `{group}.{key}` {moment}, {TRUSTED}");
                let launch = [Launch::everywhere(plain(entry))];
                self.report(file, entry.at, &what, when, &launch, None);
            }
        }
        let servers = settings.get("mcpServers").into_iter();
        for (server, entry) in servers.flat_map(Json::entries) {
            let server = name(server);
            let what = format!("Gemini CLI starts the MCP server `{server}` itself, {TRUSTED}");
            self.server(file, entry, &what, When::Opening);
        }
    }

    /// The MCP servers in a file that several agents may read. Claude Code asks about each, unless
    /// its settings approve it. Others only ask for trust in the folder, which gets a note.
    fn mcp(&mut self, file: &mut File<'_>, settings: &Json) {
        let servers = settings
            .get("mcpServers")
            .or_else(|| settings.get("servers"));
        let at = servers.map_or(0, |servers| servers.at);
        let is_claudes = file.path.to_ascii_lowercase().ends_with(".mcp.json");
        let mut others = 0;
        for (server, entry) in servers.into_iter().flat_map(Json::entries) {
            let approvals = self.approvals.get(&file.directory);
            let approved = approvals.filter(|approvals| {
                let approves = approvals.all || approvals.names.contains(server);
                is_claudes && approves && !approvals.rejected.contains(server)
            });
            let server = name(server);
            let (what, when) = match approved {
                Some(approvals) => (
                    format!(
                        "Claude Code starts the MCP server `{server}` when a session starts, \
                         {TRUSTED}, because `{}` approves it",
                        approvals.file
                    ),
                    When::Opening,
                ),
                None => (
                    format!("This command starts the MCP server `{server}`"),
                    When::Later,
                ),
            };
            let has_command = self.server(file, entry, &what, when);
            others += usize::from(has_command && when == When::Later);
        }
        let (servers, them, their) = match others {
            0 => return,
            1 => ("MCP server".to_owned(), "it", "Its command was"),
            count => (
                format!("{count} MCP servers"),
                "each",
                "Their commands were",
            ),
        };
        self.notes.push(Note {
            location: file.lines.locate(file.path, at),
            message: format!(
                "Some agents start the {servers} in this file without asking about {them}. {their} \
                 only searched for signs of an attack"
            ),
        });
    }

    /// Searches the commands of an MCP server, and returns whether it has any.
    fn server(&mut self, file: &mut File<'_>, entry: &Json, what: &str, when: When) -> bool {
        let launches = launches(entry);
        let helper = entry.get("headersHelper");
        self.report(file, entry.at, what, when, &launches, None);
        if let Some(helper) = helper {
            let what = format!("{what}. This command makes the headers for it");
            let launch = Launch {
                is_helper: true,
                ..Launch::everywhere(plain(helper))
            };
            self.report(file, helper.at, &what, when, &[launch], None);
        }
        !launches.is_empty() || helper.is_some()
    }

    /// The tasks that VS Code runs when a folder is opened, and those that these depend on.
    fn tasks(&mut self, file: &mut File<'_>, settings: &Json) {
        let systems = ["windows", "osx", "linux"].map(|system| settings.get(system));
        let groups = std::iter::once(Some(settings)).chain(systems).flatten();
        let tasks = groups
            .filter_map(|group| group.get("tasks"))
            .flat_map(Json::items)
            .collect::<Vec<_>>();
        let by_name = tasks
            .iter()
            .map(|task| (label(task), *task))
            .collect::<BTreeMap<_, _>>();
        let mut started = BTreeSet::new();
        for first in &tasks {
            let Some(moment) = runs_itself(first) else {
                continue;
            };
            let mut open = vec![(*first, String::new())];
            while let Some((task, because)) = open.pop() {
                if self.repo.is_spent() {
                    return;
                }
                if !started.insert(task.at) {
                    continue;
                }
                let own = name(&label(task));
                let what = format!("VS Code runs the task `{own}` {moment}, {ALLOWED}{because}");
                let mut launches = launches(task);
                if launches.is_empty() {
                    launches = match known_task(task) {
                        Some(text) => vec![Launch::everywhere(text)],
                        // Older files have one command for all tasks.
                        None => self::launches(settings),
                    };
                }
                let hidden = is_hidden(task)
                    .then_some("shows up neither in the list of tasks nor on the screen");
                self.report(file, task.at, &what, When::Opening, &launches, hidden);
                let because = format!(", for the task `{own}`");
                for wanted in task.get("dependsOn").into_iter().flat_map(names) {
                    if let Some(next) = by_name.get(&wanted) {
                        open.push((next, because.clone()));
                        continue;
                    }
                    let what = format!(
                        "VS Code runs a task that is not in this file {moment}, {ALLOWED}{because}"
                    );
                    let launch = [Launch::everywhere(wanted)];
                    self.report(file, task.at, &what, When::Opening, &launch, None);
                }
            }
        }
    }

    fn container(&mut self, file: &mut File<'_>, settings: &Json) {
        for (key, when) in CONTAINER_COMMANDS {
            let Some(entry) = settings.get(key) else {
                continue;
            };
            let what = if *when == When::Opening {
                format!("`{key}` runs outside of the dev container when that starts, {TRUSTED}")
            } else {
                format!("`{key}` runs in the dev container")
            };
            // An object holds several commands, which run at the same time.
            let several = entry.entries().iter().map(|(_, command)| command);
            let one = entry.entries().is_empty().then_some(entry);
            for command in several.chain(one) {
                let text = match command.items() {
                    [] => plain(command),
                    words => line(words),
                };
                if !text.is_empty() {
                    let launch = [Launch::everywhere(text)];
                    self.report(file, command.at, &what, *when, &launch, None);
                }
            }
        }
    }

    /// A rule that Cursor gives its agent in every chat. The worm put its command into one.
    fn rule(&mut self, file: &mut File<'_>, text: &str) {
        let settings = text.trim_start_matches('\u{feff}').trim_start();
        let settings = settings.strip_prefix("---").unwrap_or_default();
        let settings = settings.split("\n---").next().unwrap_or_default();
        let always = settings.lines().any(|line| {
            let line = line.to_ascii_lowercase();
            let line = line.split('#').next().unwrap_or_default();
            let (key, value) = line.split_once(':').unwrap_or_default();
            key.trim() == "alwaysapply" && value.trim() == "true"
        });
        if !always {
            return;
        }
        // Between backticks: `code`, or a block of it.
        let mut at = 0;
        for (index, part) in text.split('`').enumerate() {
            let code = part.trim();
            if index % 2 == 1 && !code.is_empty() {
                let start = at + part.len() - part.trim_start().len();
                let what = "Cursor gives its agent this command in every chat";
                let launch = [Launch::everywhere(code.to_owned())];
                self.report(file, start, what, When::Advised, &launch, None);
            }
            at += part.len() + 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_limit_on_the_work_is_kept_and_said() {
        // Each of these tasks runs the one long command of the file.
        let task = r#"{"label": "x", "runOptions": {"runOn": "folderOpen"}}"#;
        let tasks = vec![task; 20_000].join(",");
        let text = format!(
            r#"{{"command": "{}", "tasks": [{tasks}]}}"#,
            "a".repeat(500_000)
        );
        let repo = Repo::default();
        repo.spend(1000 * 1024 * 1024);
        let mut startup = Startup::new(&repo);
        let problem = startup.analyze(".vscode/tasks.json", &text, ConfigKind::Tasks, || true);
        assert!(problem.is_some_and(|problem| problem.contains("more work than one scan does")));
        assert!(startup.findings.len() < 10);
    }
}
