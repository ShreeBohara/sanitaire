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
    json::{Json, Lines},
    launch::{Launch, launches, plain, servers, words},
    report::{Finding, Location, Note, Severity},
    shown::{self, name},
    signs::{self, Place, When},
    tasks::{Tasks, names, runs_itself},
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

/// The MCP servers in an `.mcp.json` that Claude Code's settings beside it approve.
#[derive(Debug, Default)]
struct Approvals {
    /// The settings file.
    file: String,
    all: bool,
    names: BTreeSet<String>,
    rejected: BTreeSet<String>,
}

/// The place of the first byte of `.vscode/settings.json`, whose tasks VS Code puts together with
/// those of the `tasks.json` beside it.
const EDITOR: usize = usize::MAX / 2;

/// The tasks in a `.vscode/settings.json`.
struct Editor {
    path: String,
    lines: Lines,
    /// The directory that they are for.
    directory: String,
    tasks: Json,
}

/// A settings file.
struct File<'f> {
    path: &'f str,
    lines: Lines,
    /// The settings of the editor that belong to it.
    editor: Option<(String, Lines)>,
    /// The directory that the settings are for.
    directory: String,
    /// The messages about it so far. The same command for the same event is reported once.
    seen: BTreeSet<String>,
}

impl File<'_> {
    fn locate(&self, at: usize) -> Location {
        match &self.editor {
            Some((path, lines)) if at >= EDITOR => lines.locate(path, at - EDITOR),
            _ => self.lines.locate(self.path, at),
        }
    }
}

/// The search for commands in all settings of a repository.
pub struct Startup<'r> {
    repo: &'r Repo,
    approvals: BTreeMap<String, Approvals>,
    /// The last one, until it is clear whether there is a `tasks.json` beside it.
    editor: Option<Editor>,
    /// The files that were not read after all, and why.
    unread: Vec<(String, String)>,
    /// The commands that run by themselves.
    pub findings: Vec<Finding>,
    /// What runs later.
    pub notes: Vec<Note>,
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

impl<'r> Startup<'r> {
    /// Starts a search in the files of `repo`.
    #[must_use]
    pub fn new(repo: &'r Repo) -> Self {
        Self {
            repo,
            approvals: BTreeMap::new(),
            editor: None,
            unread: Vec::new(),
            findings: Vec::new(),
            notes: Vec::new(),
        }
    }

    /// Searches one file. `tracked` says whether it is under version control: personal settings
    /// that are not come from the person who opens the repository. Claude Code's settings have to
    /// come before the `.mcp.json` beside them, and an editor's right before the `tasks.json`; at
    /// the end, call [`finish`](Self::finish). Returns why the file could not be read, if so.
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
            editor: None,
            directory: config::project(path),
            seen: BTreeSet::new(),
        };
        let editor = self.editor.as_ref();
        let belongs = editor.is_some_and(|editor| editor.directory == file.directory);
        if kind != ConfigKind::Tasks || !belongs {
            self.editor();
        }
        let found = if kind == ConfigKind::CursorRule {
            self.rule(file, text);
            Ok(())
        } else {
            self.settings(file, text, kind)
        };
        found.err().or_else(|| self.spent())
    }

    /// Searches what is left when all files were here. Returns the files that could not be read
    /// after all, and why.
    pub fn finish(&mut self) -> Vec<(String, String)> {
        self.editor();
        std::mem::take(&mut self.unread)
    }

    /// Searches the editor's settings that turned out to have no `tasks.json` beside them.
    fn editor(&mut self) {
        let Some(editor) = self.editor.take() else {
            return;
        };
        let path = editor.path.clone();
        let file = &mut File {
            path: "",
            lines: Lines::new(""),
            editor: Some((editor.path, editor.lines)),
            directory: editor.directory,
            seen: BTreeSet::new(),
        };
        self.tasks(file, &editor.tasks);
        self.unread
            .extend(self.spent().map(|problem| (path, problem)));
    }

    fn spent(&self) -> Option<String> {
        self.repo.is_spent().then(|| {
            "reading the commands in all settings takes more work than one scan does".to_owned()
        })
    }

    fn settings(
        &mut self,
        file: &mut File<'_>,
        text: &str,
        kind: ConfigKind,
    ) -> Result<(), String> {
        let first = if kind == ConfigKind::Editor {
            EDITOR
        } else {
            0
        };
        let settings = Json::parse_from(text, first)?;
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
            ConfigKind::Tasks => {
                let mut settings = settings.expanded(None)?;
                if let Some(editor) = self.editor.take() {
                    settings = editor.tasks.merged(&settings);
                    file.editor = Some((editor.path, editor.lines));
                }
                self.tasks(file, &settings);
            }
            ConfigKind::Editor => {
                let settings = settings.expanded(Some("tasks"))?;
                self.editor = settings.get("tasks").map(|tasks| Editor {
                    path: file.path.to_owned(),
                    lines: file.lines.clone(),
                    directory: file.directory.clone(),
                    tasks: tasks.clone(),
                });
            }
            ConfigKind::Workspace => self.workspace(file, &settings)?,
            ConfigKind::DevContainer => self.container(file, &settings),
            ConfigKind::CursorRule | ConfigKind::PackageJson => {}
        }
        Ok(())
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
            if !self.repo.spend(256 + what.len() + 64 * launch.line.len()) {
                return;
            }
            let place = Place {
                repo: self.repo,
                directory: &file.directory,
                windows: launch.windows,
                when,
            };
            BTreeSet::append(&mut signs, &mut signs::find(&launch.line, &place));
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
            let command = shown::command(&launch.line, launch.is_helper);
            format!("{}{command}", system.unwrap_or_default())
        });
        let commands = commands.collect::<Vec<_>>().join(", ");
        let message = format!("{what}{verdict}: {commands}.");
        if file.seen.insert(message.clone()) {
            let location = file.locate(at);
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
            location: file.locate(at),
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
    /// its settings approve it. Others only ask for trust in the folder, which gets a note. They
    /// differ in the key that the servers have, and VS Code also takes an `.mcp.json` without one.
    fn mcp(&mut self, file: &mut File<'_>, settings: &Json) {
        let is_claudes = file.path.to_ascii_lowercase().ends_with(".mcp.json");
        let mut others = BTreeSet::new();
        let mut first = None;
        let groups = [
            (settings.get("mcpServers"), is_claudes),
            (settings.get("servers"), false),
        ];
        let wrapped = groups.into_iter().flat_map(|(group, is_claudes)| {
            let group = group.into_iter();
            group.flat_map(move |group| {
                servers(group).map(move |(own, entry)| (group.at, own, entry, is_claudes))
            })
        });
        let alone = settings.entries().iter();
        let alone = alone.map(|(own, entry)| (settings.at, own, entry, false));
        for (at, own, entry, is_claudes) in wrapped.chain(alone) {
            let approvals = self.approvals.get(&file.directory);
            let approved = approvals.filter(|approvals| {
                let approves = approvals.all || approvals.names.contains(own);
                is_claudes && approves && !approvals.rejected.contains(own)
            });
            let server = name(own);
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
            if self.server(file, entry, &what, when) && when == When::Later {
                others.insert(own);
                first = first.or(Some(at));
            }
        }
        let (servers, them, their) = match others.len() {
            0 => return,
            1 => ("MCP server".to_owned(), "it", "Its command was"),
            count => (
                format!("{count} MCP servers"),
                "each",
                "Their commands were",
            ),
        };
        self.notes.push(Note {
            location: file.locate(first.unwrap_or_default()),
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

    /// A workspace file: tasks, and settings that may hold more tasks and MCP servers.
    fn workspace(&mut self, file: &mut File<'_>, settings: &Json) -> Result<(), String> {
        let inner = settings.get("settings");
        let below = inner.map(|inner| inner.expanded(Some("tasks")));
        let below = below.transpose()?;
        let below = below.as_ref().and_then(|below| below.get("tasks"));
        let own = settings.get("tasks").map(|own| own.expanded(None));
        let tasks = match (below, own.transpose()?) {
            (Some(below), Some(own)) => Some(below.merged(&own)),
            (below, own) => own.or_else(|| below.cloned()),
        };
        if let Some(tasks) = tasks {
            self.tasks(file, &tasks);
        }
        if let Some(servers) = inner.and_then(|inner| inner.get("mcp")) {
            self.mcp(file, servers);
        }
        Ok(())
    }

    /// The tasks that VS Code runs when a folder is opened, and those that these depend on.
    fn tasks(&mut self, file: &mut File<'_>, settings: &Json) {
        let tasks = Tasks::new(settings, self.repo);
        // Several may have the same name. Each is looked at when the first one depends on it.
        let mut by_name: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for task in &tasks.all {
            by_name.entry(tasks.label(task)).or_default().push(*task);
        }
        let mut started = BTreeSet::new();
        for first in &tasks.all {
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
                let own = name(&tasks.label(task));
                let what = format!("VS Code runs the task `{own}` {moment}, {ALLOWED}{because}");
                let launches = tasks.launches(task);
                let is_hidden = tasks.is_hidden(task);
                let hidden =
                    is_hidden.then_some("shows up neither in the list of tasks nor on the screen");
                self.report(file, task.at, &what, When::Opening, &launches, hidden);
                let because = format!(", for the task `{own}`");
                for wanted in task.get("dependsOn").into_iter().flat_map(names) {
                    if let Some(next) = by_name.get_mut(&wanted) {
                        let next = std::mem::take(next).into_iter();
                        open.extend(next.map(|task| (task, because.clone())));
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
                    items => words(items),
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
