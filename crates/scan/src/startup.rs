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
    follow::{self, Repo},
    json::{Json, Lines, Value},
    launch::{Launch, launches, plain, servers, words},
    report::{COMMAND, Finding, Location, Note, Severity},
    shown::{self, name},
    signs::{self, Place, When},
    tasks::{Tasks, names, runs_itself},
    variables::{self, Variables},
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
    /// The files with an editor's settings, by the folders that they are for.
    editors: BTreeMap<String, String>,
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

/// A hook of any agent.
struct Hook<'j> {
    event: &'j str,
    /// The matcher of the group that it is in, if it is in one.
    group: Option<&'j str>,
    at: usize,
    launches: Vec<Launch>,
}

/// When an agent runs a hook.
enum Moment {
    /// As it is started, in words.
    Start(&'static str),
    /// Later. But others that read the same settings know no matcher for this event.
    Unclear,
    Later,
}

impl Hook<'_> {
    fn moment(&self, product: &str) -> Moment {
        // The matchers of a session that runs already.
        let (moment, later): (_, &[&str]) = match self.event.to_ascii_lowercase().as_str() {
            "sessionstart" => ("when a session starts", &["clear", "compact"]),
            "instructionsloaded" => (
                "when it loads its instructions",
                &["compact", "nested_traversal", "path_glob_match"],
            ),
            "workspaceopen" => ("when the folder is opened", &[]),
            _ => return Moment::Later,
        };
        // Only these two have matchers for such events, and only for a group of hooks.
        let knows_matchers = ["Claude Code", "Gemini CLI"].contains(&product);
        let is_later = self.group.is_some_and(|matcher| {
            let mut names = matcher.split(['|', ',']).map(str::trim);
            names.all(|name| later.contains(&name))
        });
        if !knows_matchers || !is_later {
            Moment::Start(moment)
        } else if product == "Claude Code" && self.event.eq_ignore_ascii_case("SessionStart") {
            Moment::Unclear
        } else {
            Moment::Later
        }
    }
}

/// The hooks in `settings`. Agents nest them differently, so this takes any nesting.
fn hooks(settings: &Json) -> Vec<Hook<'_>> {
    let mut found = Vec::new();
    for (event, groups) in settings.get("hooks").into_iter().flat_map(Json::entries) {
        let mut open = vec![(groups, None)];
        while let Some((entry, group)) = open.pop() {
            open.extend(entry.items().iter().rev().map(|item| (item, group)));
            let own = Some(entry.text_of("matcher").unwrap_or_default());
            open.extend(entry.get("hooks").map(|inner| (inner, group.or(own))));
            let launches = launches(entry);
            if !launches.is_empty() {
                found.push(Hook {
                    event,
                    group,
                    at: entry.at,
                    launches,
                });
            }
        }
    }
    found
}

/// The values that belong into `json` and may be commands themselves. A quote in another one could
/// hide them.
fn forms(variables: &mut Variables<'_>, json: &Json) -> impl Iterator<Item = Launch> {
    variables.filled(json);
    let values = std::mem::take(&mut variables.values).into_iter();
    let values = values.filter(|value| variables::is_command(value));
    values.map(|value| Launch::everywhere(value).form())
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
    /// Starts a search in the files of `repo`. `editors` are those with an editor's settings.
    pub fn new(repo: &'r Repo, editors: impl IntoIterator<Item = String>) -> Self {
        // Some systems see no difference between `.vscode` and `.VSCode`. The usual name counts more.
        let mut editors = editors.into_iter().collect::<Vec<_>>();
        editors.sort_by_key(|path| path.ends_with(".vscode/settings.json"));
        let editors = editors.into_iter();
        Self {
            repo,
            editors: editors.map(|path| (config::project(&path), path)).collect(),
            approvals: BTreeMap::new(),
            editor: None,
            unread: Vec::new(),
            findings: Vec::new(),
            notes: Vec::new(),
        }
    }

    /// The file with the settings of the editor for a folder.
    fn beside(&self, folder: &str) -> Option<String> {
        let path = follow::join(folder, ".vscode/settings.json")?;
        let known = self.editors.get(&config::project(&path));
        Some(known.cloned().unwrap_or(path))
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
        let variables = Variables::new(None, Some(path.clone()), self.repo);
        self.tasks(file, &editor.tasks, variables);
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
            ConfigKind::Mcp => {
                let editor = self.beside(&file.directory);
                self.mcp(file, &settings, Variables::new(None, editor, self.repo));
            }
            ConfigKind::Tasks => {
                let mut settings = settings.expanded(None)?;
                if let Some(editor) = self.editor.take() {
                    settings = editor.tasks.merged(&settings);
                    file.editor = Some((editor.path, editor.lines));
                }
                let editor = self.beside(&file.directory);
                self.tasks(file, &settings, Variables::new(None, editor, self.repo));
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
                is_helper: launch.is_helper,
            };
            BTreeSet::append(&mut signs, &mut signs::find(&launch.line, &place));
        }
        let mut shown = launches.iter().filter(|launch| !launch.is_form).peekable();
        if shown.peek().is_none() || (when != When::Opening && signs.is_empty()) {
            return;
        }
        let severity = if signs.is_empty() {
            Severity::Medium
        } else {
            Severity::High
        };
        let verdict = signs.iter().map(|sign| format!(". It {sign}"));
        let verdict = verdict.collect::<String>();
        let commands = shown.map(|launch| {
            let system = launch.system.map(|system| format!("on {system} "));
            let command = shown::command(&launch.line, launch.is_helper);
            format!("{}{command}", system.unwrap_or_default())
        });
        let commands = commands.collect::<Vec<_>>().join(", ");
        let message = format!("{what}{verdict}: {commands}.");
        if file.seen.insert(message.clone()) {
            let location = file.locate(at);
            let finding = Finding::new(COMMAND, message, location, Vec::new());
            self.findings.push(finding.with_severity(severity));
        }
    }

    /// The hooks of an agent. `asked` says what it asks before it runs them.
    fn hooks(&mut self, file: &mut File<'_>, settings: &Json, product: &str, asked: &str) {
        let mut later: BTreeMap<String, usize> = BTreeMap::new();
        for hook in hooks(settings) {
            let event = format!("`{}`", name(hook.event));
            let (what, when) = match hook.moment(product) {
                Moment::Start(moment) => (
                    format!("{product} runs this hook {moment}, {asked}"),
                    When::Opening,
                ),
                Moment::Unclear => (
                    format!(
                        "{product} runs this hook only when a session is cleared or compacted, but \
                         Cursor, GitHub Copilot and Grok Build also read this file, know no such \
                         limit, and may run it when a session starts"
                    ),
                    When::Opening,
                ),
                Moment::Later => (format!("{product} runs this hook at {event}"), When::Later),
            };
            self.report(file, hook.at, &what, when, &hook.launches, None);
            if when == When::Later {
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
                let launches = Launch::text(plain(entry));
                self.report(file, entry.at, &what, when, &launches, None);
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
    fn mcp(&mut self, file: &mut File<'_>, settings: &Json, mut variables: Variables<'_>) {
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
            // This is what VS Code runs. The others run what is above.
            if let Some(filled) = variables.filled(entry) {
                let what = format!("This command starts the MCP server `{server}`");
                let mut launches = launches(&filled);
                launches.extend(forms(&mut variables, entry));
                self.report(file, entry.at, &what, When::Later, &launches, None);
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
        let unknown = variables.unknown.map(|setting| {
            let setting = name(&setting);
            format!(
                ". This scan did not find the setting `{setting}`, which is a part of a command"
            )
        });
        self.notes.push(Note {
            location: file.locate(first.unwrap_or_default()),
            message: format!(
                "Some agents start the {servers} in this file without asking about {them}. {their} \
                 only searched for signs of an attack{}",
                unknown.unwrap_or_default()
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
        let below = |key| {
            let below = inner.map(|inner| inner.expanded(Some(key))).transpose()?;
            Ok::<_, String>(below.as_ref().and_then(|below| below.get(key)).cloned())
        };
        let own = settings.get("tasks").map(|own| own.expanded(None));
        let tasks = match (below("tasks")?, own.transpose()?) {
            (Some(below), Some(own)) => Some(below.merged(&own)),
            (below, own) => own.or(below),
        };
        if let Some(tasks) = tasks {
            // They run in the first folder.
            let folder = settings.get("folders").map(Json::items).unwrap_or_default();
            let folder = folder.first().and_then(|folder| folder.text_of("path"));
            let folder = follow::join(&file.directory, folder.unwrap_or("."));
            let editor = folder.and_then(|folder| self.beside(&folder));
            self.tasks(file, &tasks, Variables::new(inner, editor, self.repo));
        }
        if let Some(servers) = below("mcp")? {
            self.mcp(file, &servers, Variables::new(inner, None, self.repo));
        }
        Ok(())
    }

    /// The tasks that VS Code runs when a folder is opened, and those that these depend on.
    fn tasks(&mut self, file: &mut File<'_>, settings: &Json, mut variables: Variables<'_>) {
        let filled = variables.filled(settings);
        let tasks = Tasks::new(filled.as_ref().unwrap_or(settings), self.repo);
        let written = Tasks::new(settings, self.repo);
        let by_place = filled.iter().flat_map(|_| &written.all);
        let by_place = by_place.map(|task| (task.at, *task));
        let by_place = by_place.collect::<BTreeMap<_, _>>();
        // The command that tasks without one share.
        let shared = settings.entries().iter().filter(|(key, _)| key != "tasks");
        let shared = Json {
            at: settings.at,
            value: Value::Object(shared.cloned().collect()),
        };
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
                let mut launches = tasks.launches(task);
                // VS Code takes some settings only from the person, so the values may be others.
                if let Some(task) = by_place.get(&task.at) {
                    launches.extend(written.launches(task).into_iter().map(Launch::form));
                    launches.extend(forms(&mut variables, task));
                    // It may have one for some systems only.
                    if task.get("command").is_none() {
                        launches.extend(forms(&mut variables, &shared));
                    }
                }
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
        let mut startup = Startup::new(&repo, []);
        let problem = startup.analyze(".vscode/tasks.json", &text, ConfigKind::Tasks, || true);
        assert!(problem.is_some_and(|problem| problem.contains("more work than one scan does")));
        assert!(startup.findings.len() < 10);
    }

    #[test]
    fn the_editor_s_settings_are_those_with_the_usual_name() {
        let files = [
            ".vscode/settings.json",
            ".VSCode/settings.json",
            "B/.VSCode/Settings.json",
        ];
        let repo = Repo::default();
        let startup = Startup::new(&repo, files.map(ToOwned::to_owned));
        let beside = |folder| startup.beside(folder).unwrap_or_default();
        assert_eq!(beside(""), files[0]);
        assert_eq!(beside("./B/"), files[2]);
        assert_eq!(beside("b"), "b/.vscode/settings.json");
    }
}
