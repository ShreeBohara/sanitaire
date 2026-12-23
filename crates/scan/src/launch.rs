//! What settings start: a command, with the directory it starts in and the variables set for it.

use std::iter;

use crate::{
    json::{Json, Value},
    variables,
};

/// Ways to write the directory that a command starts in anyway.
const USUAL: &[&str] = &[
    "",
    ".",
    "./",
    "${workspaceFolder}",
    "${workspaceFolder}/",
    "${workspaceRoot}",
];

/// The keys that hold a command, with the system that it is for.
const COMMANDS: &[(&str, Option<&str>)] = &[
    ("command", None),
    ("exec", None),
    ("bash", None),
    ("linux", Some("Linux")),
    ("osx", Some("macOS")),
    ("windows", Some("Windows")),
    ("powershell", Some("Windows")),
];

/// The keys that say how it starts.
const PARTS: &[&str] = &["args", "cwd", "env", "shell"];

/// A command, for all systems or for one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Launch {
    /// The system, if it is for one.
    pub system: Option<&'static str>,
    /// Whether it is written for Windows.
    pub windows: bool,
    /// Whether it prints a credential.
    pub is_helper: bool,
    /// Whether it is another form of a command, which is searched but not shown.
    pub is_form: bool,
    /// All of it as a shell would take it: `cd app && export PORT=80 && node server.js`.
    pub line: String,
}

impl Launch {
    /// A command for all systems that starts in the usual directory.
    pub(crate) fn everywhere(line: String) -> Self {
        Self {
            line,
            ..Self::default()
        }
    }

    /// The command `text`, and what else an agent may make of it before it runs.
    pub(crate) fn text(text: String) -> Vec<Self> {
        let forms = variables::forms(&text).into_iter();
        let forms = forms.map(|form| Self::everywhere(form).form());
        iter::once(Self::everywhere(text.clone()))
            .chain(forms)
            .collect()
    }

    /// The same as another form of a command.
    pub(crate) fn form(self) -> Self {
        Self {
            is_form: true,
            ..self
        }
    }
}

/// `text` as one word for a shell.
pub(crate) fn word(text: &str) -> String {
    let safe = |c: char| c.is_alphanumeric() || "-_./=:@%+,~${}".contains(c);
    if !text.is_empty() && text.chars().all(safe) {
        text.to_owned()
    } else {
        format!("'{}'", text.replace('\'', r"'\''"))
    }
}

/// The text of a command. VS Code also takes `{"value": …, "quoting": …}` and lists of parts.
pub(crate) fn plain(value: &Json) -> String {
    match &value.value {
        Value::Text(text) => text.clone(),
        Value::List(items) => items.iter().map(plain).collect::<Vec<_>>().join(" "),
        Value::Object(_) => value.get("value").map(plain).unwrap_or_default(),
        Value::True | Value::Other(_) => String::new(),
    }
}

/// The text of an argument or a variable, which may also be a number.
fn literal(value: &Json) -> String {
    match &value.value {
        Value::True => "true".to_owned(),
        Value::Other(text) => text.clone(),
        _ => plain(value),
    }
}

/// Words as one line that a shell reads as the same words.
pub(crate) fn words(words: &[Json]) -> String {
    let words = words.iter().map(|value| word(&literal(value)));
    words.collect::<Vec<_>>().join(" ")
}

/// A command with what is done before it.
pub(crate) fn line<'j>(
    directory: Option<&str>,
    variables: impl IntoIterator<Item = &'j (String, Json)>,
    command: &str,
) -> String {
    let mut line = String::new();
    if let Some(directory) = directory.filter(|directory| !USUAL.contains(directory)) {
        line.push_str(&format!("cd {} && ", word(directory)));
    }
    let variables = variables.into_iter();
    let variables = variables
        .map(|(name, value)| format!(" {}={}", word(name), word(&literal(value))))
        .collect::<String>();
    if !variables.is_empty() {
        line.push_str(&format!("export{variables} && "));
    }
    line + command
}

/// The entries of `group`, and what an older format of VS Code has in the `config` of each.
pub(crate) fn servers(group: &Json) -> impl Iterator<Item = (&String, &Json)> {
    group.entries().iter().flat_map(|(name, entry)| {
        let settings = [Some(entry), entry.get("config")];
        settings
            .into_iter()
            .flatten()
            .map(move |entry| (name, entry))
    })
}

/// The command of a hook or server, with its arguments, for each system that has its own, and what
/// else an agent may make of it.
pub(crate) fn launches(entry: &Json) -> Vec<Launch> {
    let mut found = written(entry);
    if !found.is_empty() {
        let parts = entry.entries().iter();
        let parts = parts.filter(|(key, _)| {
            PARTS.contains(&key.as_str()) || COMMANDS.iter().any(|(command, _)| command == key)
        });
        let parts = Json {
            at: entry.at,
            value: Value::Object(parts.cloned().collect()),
        };
        let (forms, texts) = variables::forms_of(&parts);
        let forms = forms.iter().flat_map(written);
        let forms = forms.chain(texts.into_iter().map(Launch::everywhere));
        found.extend(forms.map(Launch::form));
    }
    found
}

/// The command as it is written.
fn written(entry: &Json) -> Vec<Launch> {
    let shell = entry.text_of("shell").unwrap_or_default();
    let is_power = ["powershell", "pwsh"].contains(&shell.to_ascii_lowercase().as_str());
    let args = entry.get("args").map(Json::items).unwrap_or_default();
    let variables = entry.get("env").map(Json::entries).unwrap_or_default();
    let mut found: Vec<Launch> = Vec::new();
    for (key, system) in COMMANDS {
        let mut command = entry.get(key).map(plain).unwrap_or_default();
        if command.trim().is_empty() {
            continue;
        }
        if !args.is_empty() {
            command = format!("{command} {}", words(args));
        }
        let line = line(entry.text_of("cwd"), variables, &command);
        if !found.iter().any(|launch| launch.line == line) {
            found.push(Launch {
                system: *system,
                windows: *system == Some("Windows") || is_power,
                line,
                ..Launch::default()
            });
        }
    }
    found
}
