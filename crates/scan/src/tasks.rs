//! What VS Code runs for a task. The task, its file, and the parts of both for one system may each
//! say something about the command, its arguments, the shell, the directory and the variables. The
//! rules are those of VS Code's `taskConfiguration.ts` and `terminalTaskSystem.ts`.

use std::collections::BTreeSet;

use crate::{
    agents,
    follow::Repo,
    json::{Json, Value},
    launch::{self, Launch, plain, word},
};

/// The systems that may have settings of their own: their key and their name.
const SYSTEMS: [(&str, &str); 3] = [("linux", "Linux"), ("osx", "macOS"), ("windows", "Windows")];

const WINDOWS: usize = 2;

/// Types of tasks whose command VS Code makes itself.
const BUILT_IN: &[&str] = &["npm", "typescript", "gulp", "grunt", "jake"];

/// An argument, and how it asks to be quoted.
type Word = (String, Option<String>);

/// An argument of a task. VS Code leaves out what is no text. So what this gives has a length, and
/// takes work from the limit when it is looked at.
fn argument(value: &Json) -> Option<Word> {
    match &value.value {
        Value::Text(_) | Value::List(_) => Some((plain(value), None)),
        Value::Object(_) => {
            let quoting = value.text_of("quoting").unwrap_or("strong");
            let text = plain(value);
            (!text.is_empty()).then(|| (text, Some(quoting.to_ascii_lowercase())))
        }
        Value::True | Value::Other(_) => None,
    }
}

/// What a shell reads as quotes, or what settings say that it does. VS Code puts these around a
/// word without looking at what is in it.
struct Quotes<'j> {
    strong: &'j str,
    weak: &'j str,
    escape: &'j str,
    /// What is escaped, if that is more than blanks.
    escaped: Option<&'j str>,
}

impl<'j> Quotes<'j> {
    /// Those of the shell `program`.
    fn of(program: &str, windows: bool) -> Self {
        let name = agents::program_name(program).to_ascii_lowercase();
        let power = ["powershell", "pwsh"].contains(&name.as_str());
        if name == "cmd" {
            Self {
                strong: "\"",
                weak: "",
                escape: "",
                escaped: None,
            }
        } else {
            let power = power || (windows && !["bash", "zsh"].contains(&name.as_str()));
            Self {
                strong: "'",
                weak: "\"",
                escape: if power { "`" } else { "\\" },
                escaped: Some(if power { " \"'()" } else { " \"'" }),
            }
        }
    }

    /// Those that settings describe.
    fn read(settings: &'j Json) -> Self {
        let text = |key| settings.text_of(key).unwrap_or_default();
        let escape = settings.get("escape");
        Self {
            strong: text("strong"),
            weak: text("weak"),
            escape: escape
                .and_then(|escape| escape.text().or_else(|| escape.text_of("escapeChar")))
                .unwrap_or_default(),
            escaped: escape.and_then(|escape| escape.text_of("charsToEscape")),
        }
    }

    /// Whether VS Code finds a blank outside of quotes in `text`.
    fn is_open(&self, text: &str) -> bool {
        let is = |quote: &str, c: char| quote.strip_prefix(c) == Some("");
        let ends = text.chars().next().zip(text.chars().next_back());
        if let Some((first, last)) = ends
            && first == last
            && text.len() > first.len_utf8()
            && (is(self.strong, first) || is(self.weak, first))
        {
            return false;
        }
        let mut quote = None;
        let mut chars = text.chars();
        while let Some(c) = chars.next() {
            if quote.is_some() {
                quote = quote.filter(|quote| *quote != c);
            } else if self.escaped.is_none() && is(self.escape, c) {
                chars.next();
            } else if is(self.strong, c) || is(self.weak, c) {
                quote = Some(c);
            } else if c == ' ' {
                return true;
            }
        }
        false
    }

    fn quote(&self, text: &str, kind: &str) -> String {
        match kind {
            "escape" => {
                let escaped = self.escaped.unwrap_or(" ");
                let parts = text.chars().map(|c| {
                    let escape = if escaped.contains(c) { self.escape } else { "" };
                    format!("{escape}{c}")
                });
                parts.collect()
            }
            "weak" => format!("{0}{text}{0}", self.weak),
            _ => format!("{0}{text}{0}", self.strong),
        }
    }

    fn word(&self, (text, kind): &Word) -> String {
        match kind {
            Some(kind) => self.quote(text, kind),
            None if self.is_open(text) => self.quote(text, "strong"),
            None => text.clone(),
        }
    }

    /// How much work the line is at most. Settings may ask for quotes of any length.
    fn work(&self, command: &Word, args: &[Word]) -> usize {
        let quotes = 2 * (self.strong.len() + self.weak.len());
        let escape = self.escape.len() + self.escaped.map_or(1, str::len);
        let words = std::iter::once(command).chain(args);
        let work = words.map(|(text, kind)| match kind.as_deref() {
            Some("escape") => text.len().saturating_mul(1 + escape),
            _ => text.len() + quotes,
        });
        work.fold(0, usize::saturating_add)
    }

    /// The line that the shell gets.
    fn line(&self, command: &Word, args: &[Word]) -> String {
        if args.is_empty() && command.1.is_none() {
            return command.0.clone();
        }
        let words = std::iter::once(command).chain(args);
        let words = words.map(|word| self.word(word));
        words.collect::<Vec<_>>().join(" ")
    }
}

/// The items of a list, or the one text that stands for them.
fn list(value: &Json) -> &[Json] {
    match value.items() {
        [] if value.text().is_some() => std::slice::from_ref(value),
        items => items,
    }
}

/// What settings say about how something runs.
#[derive(Debug, Clone, Default)]
struct Layer<'j> {
    command: Option<Word>,
    args: Option<Vec<Word>>,
    in_shell: Option<bool>,
    /// What goes before the name of a task that is an argument of the file's command.
    selector: Option<&'j str>,
    /// Whether that name is left out.
    is_nameless: Option<bool>,
    directory: Option<&'j str>,
    variables: Option<Vec<&'j (String, Json)>>,
    shell: Option<&'j str>,
    shell_args: Option<&'j [Json]>,
    quoting: Option<&'j Json>,
    reveal: Option<&'j str>,
}

impl<'j> Layer<'j> {
    fn read(settings: &'j Json) -> Self {
        let options = settings.get("options");
        let option = |key| options.and_then(|options| options.get(key));
        // An older way to name a shell.
        let old = settings.get("isShellCommand");
        let shell = option("shell").or(old.filter(|_| options.is_some()));
        let part = |key| shell.and_then(|shell| shell.get(key));
        let presentation = settings.get("presentation");
        let presentation = presentation.or_else(|| settings.get("terminal"));
        let reveal = presentation.and_then(|presentation| presentation.text_of("reveal"));
        let is_nameless = settings.get("suppressTaskName");
        let args = settings.get("args");
        Self {
            command: settings.get("command").and_then(argument),
            args: args.map(|args| list(args).iter().filter_map(argument).collect()),
            in_shell: match settings.text_of("type") {
                Some("shell") => Some(true),
                _ if old.is_some() => Some(true),
                Some("process") => Some(false),
                _ => None,
            },
            selector: settings.text_of("taskSelector"),
            is_nameless: is_nameless.map(|is_nameless| is_nameless.value == Value::True),
            directory: option("cwd").and_then(Json::text),
            variables: option("env").map(|env| env.entries().iter().collect()),
            shell: part("executable").and_then(Json::text),
            shell_args: part("args").map(list),
            quoting: part("quoting"),
            reveal: reveal.or_else(|| settings.text_of("showOutput")),
        }
    }

    /// These settings, with those for one system in their place. `is_old` is about the format.
    fn with(&self, own: Self, is_old: bool) -> Self {
        let args = match (&self.args, own.args) {
            (Some(all), Some(own)) if is_old => Some([all.as_slice(), &own].concat()),
            (all, own) => own.or_else(|| all.clone()),
        };
        let command = own.command.or_else(|| self.command.clone());
        let variables = match (&self.variables, own.variables) {
            (Some(all), Some(own)) => {
                let names = own.iter().map(|(name, _)| name).collect::<BTreeSet<_>>();
                let others = all.iter().filter(|(name, _)| !names.contains(name));
                Some(others.chain(&own).copied().collect())
            }
            (all, own) => own.or_else(|| all.clone()),
        };
        Self {
            command,
            args,
            in_shell: own.in_shell.or(self.in_shell),
            selector: own.selector.or(self.selector),
            is_nameless: own.is_nameless.or(self.is_nameless),
            directory: own.directory.or(self.directory),
            variables,
            shell: own.shell.or(self.shell),
            shell_args: own.shell_args.or(self.shell_args),
            quoting: own.quoting.or(self.quoting),
            reveal: own.reveal.or(self.reveal),
        }
    }
}

/// What the settings of a task or of a file come to on each system.
struct Layers<'j> {
    any: Layer<'j>,
    /// The same for each of [`SYSTEMS`] that has a part of its own.
    own: [Option<Layer<'j>>; 3],
}

impl<'j> Layers<'j> {
    fn read(settings: &'j Json, is_old: bool) -> Self {
        let any = Layer::read(settings);
        let own = SYSTEMS.map(|(key, _)| {
            let part = settings.get(key).map(Layer::read);
            part.map(|part| any.with(part, is_old))
        });
        Self { any, own }
    }

    fn on(&self, system: Option<usize>) -> &Layer<'j> {
        let own = system.and_then(|system| self.own[system].as_ref());
        own.unwrap_or(&self.any)
    }
}

/// The tasks in one file.
pub(crate) struct Tasks<'j> {
    /// Keeps the limit on the work.
    repo: &'j Repo,
    /// All of them.
    pub all: Vec<&'j Json>,
    /// What the file says for each of them.
    layers: Layers<'j>,
    /// Whether the file has the format from before 2016.
    is_old: bool,
}

impl<'j> Tasks<'j> {
    /// The tasks in `settings`, whose keys with dots are [expanded](Json::expanded).
    pub(crate) fn new(settings: &'j Json, repo: &'j Repo) -> Self {
        let parts = SYSTEMS.map(|(system, _)| settings.get(system));
        let parts = std::iter::once(Some(settings)).chain(parts).flatten();
        let lists = parts.filter_map(|part| part.get("tasks"));
        let is_old = settings.text_of("version") == Some("0.1.0");
        Self {
            repo,
            all: lists.flat_map(Json::numbered).collect(),
            layers: Layers::read(settings, is_old),
            is_old,
        }
    }

    /// The name of `task`, by which others depend on it. The old format knows only `taskName`.
    pub(crate) fn label(&self, task: &Json) -> String {
        let old = task.text_of("taskName").filter(|_| self.is_old);
        old.map_or_else(|| label(task), ToOwned::to_owned)
    }

    /// What VS Code runs for `task`, for each system on which that differs. Leaves out what takes
    /// more work than the limit allows.
    pub(crate) fn launches(&self, task: &Json) -> Vec<Launch> {
        let own = Layers::read(task, self.is_old);
        let kind = task.text_of("type");
        let is_custom = matches!(kind, None | Some("shell" | "process" | "$customized"));
        let mut found: Vec<Launch> = Vec::new();
        for system in [None, Some(0), Some(1), Some(2)] {
            let differs = system.is_none_or(|system| {
                own.own[system].is_some() || self.layers.own[system].is_some()
            });
            // Only VS Code's own kinds of tasks have parts for a system and take from the file.
            if !differs || (system.is_some() && !is_custom) {
                continue;
            }
            let windows = system == Some(WINDOWS);
            let nothing = Layer::default();
            let file = if is_custom {
                self.layers.on(system)
            } else {
                &nothing
            };
            if let Some(line) = self.line(task, own.on(system), file, windows)
                && !found.iter().any(|launch| launch.line == line)
            {
                found.push(Launch {
                    system: system.map(|system| SYSTEMS[system].1),
                    windows,
                    line,
                    ..Launch::default()
                });
            }
        }
        found
    }

    /// What VS Code runs for `task`, about which `own` and `file` say what they say on one system.
    fn line(
        &self,
        task: &Json,
        own: &Layer<'_>,
        file: &Layer<'_>,
        windows: bool,
    ) -> Option<String> {
        let nothing = Layer::default();
        let own_command = own.command.as_ref().filter(|(text, _)| !text.is_empty());
        // A task that only waits for others takes nothing from the file.
        let file = if own_command.is_some() || task.get("dependsOn").is_none() {
            file
        } else {
            &nothing
        };
        let shell = own.shell.or(file.shell).filter(|shell| !shell.is_empty());
        let shell_args = own.shell_args.or(file.shell_args).unwrap_or_default();
        let quotes = own.quoting.or(file.quoting).map_or_else(
            || Quotes::of(shell.unwrap_or_default(), windows),
            Quotes::read,
        );
        let mut directory = own.directory.or(file.directory);
        let mut in_shell = own.in_shell.or(file.in_shell).unwrap_or(false);
        let mut command = if let Some(known) = known_task(task, &quotes) {
            directory = directory.or_else(|| task.text_of("path"));
            in_shell = true;
            known
        } else {
            let command = own_command.or(file.command.as_ref())?;
            let mut args = Vec::new();
            if own_command.is_none() {
                args.extend(file.args.iter().flatten().cloned());
                let is_nameless = own.is_nameless.or(file.is_nameless);
                if !is_nameless.unwrap_or(!self.is_old) {
                    let selector = own.selector.or(file.selector).unwrap_or_default();
                    args.push((format!("{selector}{}", self.label(task)), None));
                }
            }
            args.extend(own.args.iter().flatten().cloned());
            // Nobody knows what an extension does with a command.
            in_shell |= !matches!(task.text_of("type"), None | Some("process" | "$customized"));
            if in_shell {
                if !self.repo.spend(quotes.work(command, &args)) {
                    return None;
                }
                quotes.line(command, &args)
            } else {
                let args = args.iter().map(|(text, _)| format!(" {}", word(text)));
                command.0.clone() + &args.collect::<String>()
            }
        };
        if command.trim().is_empty() {
            return None;
        }
        if in_shell && let Some(shell) = shell {
            let args = launch::words(shell_args);
            let blank = if args.is_empty() { "" } else { " " };
            command = format!("{}{blank}{args} {}", word(shell), word(&command));
        } else if in_shell && !shell_args.is_empty() {
            let (program, flag) = if windows {
                ("powershell", "-Command")
            } else {
                ("sh", "-c")
            };
            // VS Code adds this option unless it is there already.
            let args = shell_args.iter().map(plain).collect::<Vec<_>>();
            let at = args.iter().rposition(|arg| arg.eq_ignore_ascii_case(flag));
            let has = at.is_some_and(|at| args[at + 1..].iter().all(|arg| arg.starts_with('-')));
            let flag = if has { "" } else { flag };
            let blank = if has { "" } else { " " };
            let args = launch::words(shell_args);
            command = format!("{program} {args}{blank}{flag} {}", word(&command));
        }
        let variables = own.variables.as_ref().or(file.variables.as_ref());
        let variables = variables.into_iter().flatten().copied();
        Some(launch::line(directory, variables, &command))
    }

    /// Whether nobody sees `task`: neither in the list of tasks nor, while it runs, on the screen.
    pub(crate) fn is_hidden(&self, task: &Json) -> bool {
        let own = Layers::read(task, self.is_old);
        let mut systems = [None, Some(0), Some(1), Some(2)].into_iter();
        task.is_true("hide")
            && systems.any(|system| {
                let reveal = own.on(system).reveal.or(self.layers.on(system).reveal);
                reveal.is_some_and(|reveal| reveal.eq_ignore_ascii_case("never"))
            })
    }
}

/// The name of a task, or what VS Code calls it if it has none.
fn label(task: &Json) -> String {
    let own = task.text_of("label").or_else(|| task.text_of("taskName"));
    let kind = task.text_of("type").unwrap_or("task");
    match (own, task.text_of("script")) {
        (Some(own), _) => own.to_owned(),
        (None, Some(script)) => format!("{kind}: {script}"),
        (None, None) => kind.to_owned(),
    }
}

/// What a task runs whose command is not in the file, but made by VS Code or an extension.
fn known_task(task: &Json, quotes: &Quotes<'_>) -> Option<String> {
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
    let is_made = BUILT_IN.contains(&kind) || task.get("command").is_none();
    match (kind, task.text_of("script")) {
        ("shell" | "process" | "$customized", _) => None,
        _ if !is_made => None,
        ("npm", Some("install")) => Some("npm install".to_owned()),
        ("npm", Some(script)) => {
            let quoting = if script.contains("--") {
                "weak"
            } else {
                "strong"
            };
            let has_blank = script.contains(char::is_whitespace);
            let script = if has_blank {
                quotes.quote(script, quoting)
            } else {
                script.to_owned()
            };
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
pub(crate) fn names(wanted: &Json) -> Vec<String> {
    match &wanted.value {
        Value::Text(text) => vec![text.clone()],
        Value::List(items) => items.iter().flat_map(names).collect(),
        Value::Object(_) => vec![label(wanted)],
        Value::True | Value::Other(_) => Vec::new(),
    }
}

/// When VS Code runs a task by itself, if it does. It asks about trust in the folder, and once for
/// all folders whether tasks may start by themselves.
pub(crate) fn runs_itself(task: &Json) -> Option<&'static str> {
    let options = task.get("runOptions");
    let on = options.and_then(|options| options.text_of("runOn"));
    match on?.to_ascii_lowercase().as_str() {
        "folderopen" => Some("when the folder is opened"),
        "worktreecreated" => Some("when a Git worktree is created"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_of_any_length_are_not_written_out() {
        // Settings of a few hundred kB ask for a line of 100 MB.
        let long = "a".repeat(100_000);
        let words = vec![r#"{"value": "b"}"#; 500].join(",");
        let escaped = format!(
            r#"{{"value": "{}", "quoting": "escape"}}"#,
            "a".repeat(1000)
        );
        for (args, quoting) in [
            (&words, format!(r#""strong": "{long}""#)),
            (
                &escaped,
                format!(r#""escape": {{"escapeChar": "{long}", "charsToEscape": "a"}}"#),
            ),
        ] {
            let settings = format!(
                r#"{{"tasks": [{{"type": "shell", "command": "x", "args": [{args}],
                    "options": {{"shell": {{"executable": "sh", "quoting": {{{quoting}}}}}}}}}]}}"#
            );
            let settings = Json::parse(&settings).unwrap();
            for (left, lines) in [(200_000_000, 1), (50_000_000, 0)] {
                let repo = Repo::default();
                repo.spend(1024 * 1024 * 1024 - left);
                let tasks = Tasks::new(&settings, &repo);
                assert_eq!(tasks.launches(tasks.all[0]).len(), lines);
                assert_eq!(repo.is_spent(), lines == 0);
            }
        }
    }
}
