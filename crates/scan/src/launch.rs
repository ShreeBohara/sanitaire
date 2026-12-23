//! What settings start: a command, with the directory it starts in and the variables set for it.

use crate::json::{Json, Value};

/// Ways to write the directory that a command starts in anyway.
const USUAL: &[&str] = &[
    "",
    ".",
    "./",
    "${workspaceFolder}",
    "${workspaceFolder}/",
    "${workspaceRoot}",
];

/// A command, for all systems or for one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Launch {
    /// The system, if it is for one.
    pub system: Option<&'static str>,
    /// Whether it is written for Windows.
    pub windows: bool,
    /// Whether it prints a credential.
    pub is_helper: bool,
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

/// The command of a hook or server, with its arguments, for each system that has its own.
pub(crate) fn launches(entry: &Json) -> Vec<Launch> {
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
    let is_power = ["powershell", "pwsh"].contains(&shell.to_ascii_lowercase().as_str());
    let args = entry.get("args").map(Json::items).unwrap_or_default();
    let variables = entry.get("env").map(Json::entries).unwrap_or_default();
    let mut found: Vec<Launch> = Vec::new();
    for (key, system) in KEYS {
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
                is_helper: false,
                line,
            });
        }
    }
    found
}
