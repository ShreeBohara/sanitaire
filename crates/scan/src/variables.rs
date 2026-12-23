//! Text that agents and editors put into a command before they start it. It is in the repository
//! too, so a command could hide there: `${config:NAME}`, which VS Code looks up in its settings,
//! and `${NAME:-TEXT}`, which Claude Code and Gemini CLI replace by `TEXT` unless the variable is
//! set.

use std::{collections::BTreeMap, sync::LazyLock};

use regex::Regex;

use crate::{
    follow::{Repo, Unread},
    json::{Json, Value},
};

const START: &str = "${config:";

/// The settings of a task and of a server in which VS Code does so.
const PLACES: &[&str] = &["command", "args", "cwd", "env", "executable"];

/// How deep values may lead to other values. What is deeper stays as it is.
const MAX_DEPTH: usize = 16;

/// `${NAME:-TEXT}`. One agent cuts the text at a second `:-`.
#[allow(clippy::expect_used)]
static DEFAULT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\$\{[^}]*?:-(?P<first>[^}]*?)(?P<more>:-[^}]*)?\}").expect("valid pattern")
});

/// What an agent may put in its place: the text, its first part, or what the variable holds.
const PUT_IN: [&str; 3] = ["$first$more", "$first", "x"];

/// What else an agent may make of `text`, if there is `${NAME:-TEXT}` in it. A shell puts the text
/// in too, but there, a `|` in it is no pipe.
pub(crate) fn forms(text: &str) -> Vec<String> {
    if !DEFAULT.is_match(text) {
        return Vec::new();
    }
    let forms = PUT_IN.map(|value| DEFAULT.replace_all(text, value).into_owned());
    forms.into_iter().chain(defaults(text)).collect()
}

/// The same for all texts in `json`, and the default texts that may be commands themselves.
pub(crate) fn forms_of(json: &Json) -> (Vec<Json>, Vec<String>) {
    let mut forms = Vec::new();
    let mut texts = Vec::new();
    for value in PUT_IN {
        let mut is_there = false;
        let mut form = json.clone();
        change(&mut form, true, &mut |text| {
            if DEFAULT.is_match(text) {
                is_there = true;
                if value == "x" {
                    texts.extend(defaults(text));
                }
                *text = DEFAULT.replace_all(text, value).into_owned();
            }
        });
        if !is_there {
            break;
        }
        forms.push(form);
    }
    (forms, texts)
}

/// Each default text that may be a command, since a quote in another one could hide it.
fn defaults(text: &str) -> Vec<String> {
    let found = DEFAULT.captures_iter(text).filter_map(|hit| {
        let first = hit.name("first")?.as_str();
        is_command(first).then(|| first.to_owned())
    });
    found.collect()
}

/// Whether a value may be a whole command, and not only a name or a path.
pub(crate) fn is_command(value: &str) -> bool {
    value.trim().contains([' ', '\t', '\n', '|', ';', '&'])
}

/// The values, as far as they are in the repository.
pub(crate) struct Variables<'r> {
    /// Settings in the same file.
    own: Option<&'r Json>,
    /// The file with the editor's settings for the folder. They count more.
    path: Option<String>,
    /// Counts the work.
    repo: &'r Repo,
    /// Both, once a value is needed. None if they cannot be read.
    settings: Option<Option<Vec<Json>>>,
    /// Their part below each first part of a name.
    known: BTreeMap<String, Option<Json>>,
    /// The values that were put in last.
    pub(crate) values: Vec<String>,
    /// A name without a value here. It is in the person's own settings, or nothing starts.
    pub(crate) unknown: Option<String>,
}

impl<'r> Variables<'r> {
    pub(crate) fn new(own: Option<&'r Json>, path: Option<String>, repo: &'r Repo) -> Self {
        Self {
            own,
            path,
            repo,
            settings: None,
            known: BTreeMap::new(),
            values: Vec::new(),
            unknown: None,
        }
    }

    /// A task, a server or several with the values in it, if there is any `${config:…}`. One that
    /// is not known stays.
    pub(crate) fn filled(&mut self, json: &Json) -> Option<Json> {
        self.values.clear();
        let mut is_there = false;
        let mut filled = json.clone();
        change(&mut filled, false, &mut |text| {
            if text.contains(START) {
                is_there = true;
                *text = self.text(text, &mut Vec::new());
            }
        });
        is_there.then_some(filled)
    }

    /// `text` with the values in it, and those in them. `open` are the names on the way to it.
    fn text(&mut self, text: &str, open: &mut Vec<String>) -> String {
        let mut out = String::new();
        let mut rest = text;
        while let Some((before, after)) = rest.split_once(START) {
            out.push_str(before);
            rest = after;
            // VS Code counts brackets in a name for a server, but not for a task.
            let end = after.find(['{', '}']).unwrap_or(after.len());
            let name = &after[..end];
            let is_name = after[end..].starts_with('}') && !open.iter().any(|open| open == name);
            let value = (is_name && open.len() < MAX_DEPTH).then(|| self.value(name));
            if let Some(value) = value.flatten() {
                open.push(name.to_owned());
                let value = self.text(&value, open);
                open.pop();
                out.push_str(&value);
                self.values.push(value);
                rest = &after[end + 1..];
            } else {
                self.unknown.get_or_insert_with(|| name.to_owned());
                out.push_str(START);
            }
        }
        out + rest
    }

    /// The value of the setting `name`, as text.
    fn value(&mut self, name: &str) -> Option<String> {
        let first = name.split('.').next().unwrap_or_default();
        if !self.known.contains_key(first) {
            let below = self.below(first);
            self.known.insert(first.to_owned(), below);
        }
        let below = self.known.get(first)?.as_ref()?;
        let value = name.split('.').try_fold(below, |value, part| {
            let work = 256 + 16 * value.entries().len();
            let item = || value.items().get(part.parse::<usize>().ok()?);
            let is_done = self.repo.spend(work);
            is_done.then(|| value.get(part).or_else(item)).flatten()
        });
        let text = text(value?)?;
        // Values that lead to others many times grow fast.
        self.repo.spend(64 * text.len()).then_some(text)
    }

    /// The settings whose names start with `first`.
    fn below(&mut self, first: &str) -> Option<Json> {
        let settings = self.settings.get_or_insert_with(|| {
            let beside = match self.path.as_deref().map(|path| self.repo.read(path)) {
                Some(Ok(text)) => Some(Json::parse(&text).ok()?),
                Some(Err(Unread::Missing)) | None => None,
                Some(Err(_)) => return None,
            };
            Some(self.own.cloned().into_iter().chain(beside).collect())
        });
        let mut found: Option<Json> = None;
        for settings in settings.as_ref()? {
            if !self.repo.spend(64 * (4 + settings.entries().len())) {
                return None;
            }
            let below = settings.expanded(Some(first)).ok()?;
            found = Some(match found {
                Some(found) => found.merged(&below),
                None => below,
            });
        }
        found
    }
}

/// Calls `with` for each text in the places where VS Code puts values in, and for the names of
/// variables.
fn change(json: &mut Json, is_place: bool, with: &mut impl FnMut(&mut String)) {
    match &mut json.value {
        Value::Object(entries) => {
            for (key, value) in entries {
                if key == "env"
                    && let Value::Object(variables) = &mut value.value
                {
                    variables.iter_mut().for_each(|(name, _)| with(name));
                }
                change(value, is_place || PLACES.contains(&key.as_str()), with);
            }
        }
        Value::List(items) => {
            for item in items {
                change(item, is_place, with);
            }
        }
        Value::Text(text) if is_place => with(text),
        Value::Text(_) | Value::True | Value::Other(_) => {}
    }
}

/// What JavaScript makes of a value as text. VS Code starts nothing if it is an object.
fn text(value: &Json) -> Option<String> {
    match &value.value {
        Value::Text(text) => Some(text.clone()),
        Value::True => Some("true".to_owned()),
        Value::Other(text) => (text != "null").then(|| text.clone()),
        Value::List(items) => {
            let items = items.iter().map(|item| text(item).unwrap_or_default());
            Some(items.collect::<Vec<_>>().join(","))
        }
        Value::Object(_) => None,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::time::{Duration, Instant};

    use super::*;

    #[test]
    fn values_are_put_in_as_far_as_there_is_a_limit() {
        let settings =
            (0..100).map(|index| format!("\"a{index}\": \"${{config:a{}}}\"", index + 1));
        let settings = settings.collect::<Vec<_>>().join(",");
        let long = "x".repeat(1000);
        let own = Json::parse(&format!("{{{settings}, \"b\": \"{long}\"}}")).unwrap();
        let repo = Repo::default();
        let mut variables = Variables::new(Some(&own), None, &repo);
        assert_eq!(
            variables.text("${config:a0}", &mut Vec::new()),
            "${config:a16}"
        );
        assert_eq!(variables.unknown.as_deref(), Some("a16"));
        assert_eq!(variables.text("${config:b}", &mut Vec::new()), long);
        // There is work left to find the value, but not to use it.
        repo.spend(1024 * 1024 * 1024 - 30_000);
        assert_eq!(
            variables.text("${config:b}", &mut Vec::new()),
            "${config:b}"
        );
    }

    #[test]
    fn a_name_without_an_end_is_not_searched_to_the_end_of_the_text() {
        let repo = Repo::default();
        let own = Json::parse("{\"a\": \"b\"}").unwrap();
        let mut variables = Variables::new(Some(&own), None, &repo);
        // That would be 200 GB.
        let open = START.repeat(200_000);
        let started = Instant::now();
        let text = variables.text(&format!("{open}a}}"), &mut Vec::new());
        assert!(started.elapsed() < Duration::from_secs(15));
        assert_eq!(text.len(), open.len() - START.len() + 1);
    }
}
