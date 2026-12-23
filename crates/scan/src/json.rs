//! JSON whose values know where they are, for findings about one entry among many.

use std::collections::{BTreeMap, BTreeSet};

use crate::{config, report::Location};

/// How deep values may nest. The parser that checks the text first allows no more.
const MAX_DEPTH: usize = 128;

/// A value and where it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Json {
    /// The byte at which it starts.
    pub at: usize,
    /// What it is.
    pub value: Value,
}

/// What a value is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// Its entries, in the order of the text.
    Object(Vec<(String, Json)>),
    /// Its items.
    List(Vec<Json>),
    /// A string.
    Text(String),
    /// `true`.
    True,
    /// `false`, `null` or a number, as written.
    Other(String),
}

/// The most dots in all keys that [`Json::expanded`] takes. Each is one more level of values, and one
/// more look through the text.
const MAX_DOTS: usize = 200;

impl Json {
    /// Reads `text` as [`config::parse_json`] does.
    ///
    /// # Errors
    /// Returns the parser's message if the text is not JSON.
    pub fn parse(text: &str) -> Result<Self, String> {
        Self::parse_from(text, 0)
    }

    /// The same, with `first` as the place of the first byte. That tells the values of two files
    /// apart.
    ///
    /// # Errors
    /// Returns the parser's message if the text is not JSON.
    pub fn parse_from(text: &str, first: usize) -> Result<Self, String> {
        config::parse_json(text)?;
        let strict = text.strip_prefix('\u{feff}').unwrap_or(text);
        let clean = String::from_utf8(config::without_comments(strict))
            .map_err(|error| error.to_string())?;
        let mut parser = Parser {
            text: &clean,
            at: 0,
            skipped: first + text.len() - strict.len(),
        };
        Ok(parser.value(0))
    }

    /// The entry `key` of an object. Of two with the same key, the last counts.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Self> {
        let entry = self.entries().iter().rfind(|(name, _)| name == key);
        entry.map(|(_, value)| value)
    }

    /// The entries of an object.
    #[must_use]
    pub fn entries(&self) -> &[(String, Self)] {
        match &self.value {
            Value::Object(entries) => entries,
            _ => &[],
        }
    }

    /// The items of a list.
    #[must_use]
    pub fn items(&self) -> &[Self] {
        match &self.value {
            Value::List(items) => items,
            _ => &[],
        }
    }

    /// The text of a string.
    #[must_use]
    pub fn text(&self) -> Option<&str> {
        match &self.value {
            Value::Text(text) => Some(text),
            _ => None,
        }
    }

    /// The text of the entry `key`.
    #[must_use]
    pub fn text_of(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(Self::text)
    }

    /// Whether the entry `key` is `true`.
    #[must_use]
    pub fn is_true(&self, key: &str) -> bool {
        self.get(key)
            .is_some_and(|entry| entry.value == Value::True)
    }

    /// The entries whose key is `wanted`, or starts with it and a dot, as VS Code reads settings:
    /// `"tasks.version": "2.0.0"` is the entry `version` of the entry `tasks`, and `"tasks.0"` the
    /// first item of a list. Without `wanted`, all entries.
    ///
    /// # Errors
    /// Says so if there are more dots than anybody writes.
    pub fn expanded(&self, wanted: Option<&str>) -> Result<Self, String> {
        let is_wanted =
            |key: &str| wanted.is_none_or(|wanted| key.split('.').next() == Some(wanted));
        let entries = self.entries().iter().filter(|(key, _)| is_wanted(key));
        // Of two with the same key the last counts, in the place of the first.
        let last = entries
            .clone()
            .map(|(key, value)| (key.as_str(), value))
            .collect::<BTreeMap<_, _>>();
        let mut places: BTreeMap<&str, usize> = BTreeMap::new();
        let mut seen = BTreeSet::new();
        let mut dots = 0;
        let mut found: Vec<(String, Self)> = Vec::new();
        for (key, _) in entries {
            if !seen.insert(key.as_str()) {
                continue;
            }
            let value = last[key.as_str()];
            let (first, rest) = match key.split_once('.') {
                Some((first, rest)) => (first, Some(rest)),
                None => (key.as_str(), None),
            };
            let place = *places.entry(first).or_insert_with(|| {
                found.push((first.to_owned(), Self::empty(value.at)));
                found.len() - 1
            });
            if let Some(rest) = rest {
                dots += key.matches('.').count();
                if dots > MAX_DOTS {
                    return Err(format!("its keys have more than {MAX_DOTS} dots"));
                }
                found[place].1.set(rest, value);
            } else {
                found[place].1 = value.clone();
            }
        }
        Ok(Self {
            at: self.at,
            value: Value::Object(found),
        })
    }

    /// These entries with those of `over` laid over them, as VS Code merges its settings: objects
    /// entry by entry, everything else as a whole.
    #[must_use]
    pub fn merged(&self, over: &Self) -> Self {
        let (Value::Object(below), Value::Object(above)) = (&self.value, &over.value) else {
            return over.clone();
        };
        let last = |entries: &'_ [(String, Self)]| {
            let entries = entries.iter().enumerate();
            let entries = entries.map(|(index, (key, _))| (key.clone(), index));
            entries.collect::<BTreeMap<_, _>>()
        };
        let (last_below, last_above) = (last(below), last(above));
        let mut seen = BTreeSet::new();
        let mut found = Vec::new();
        for (key, _) in below.iter().chain(above) {
            if !seen.insert(key) {
                continue;
            }
            let below = last_below.get(key).map(|index| &below[*index].1);
            let above = last_above.get(key).map(|index| &above[*index].1);
            let value = match (below, above) {
                (Some(below), Some(above)) => Some(below.merged(above)),
                (below, above) => above.or(below).cloned(),
            };
            found.extend(value.map(|value| (key.clone(), value)));
        }
        Self {
            at: over.at,
            value: Value::Object(found),
        }
    }

    fn empty(at: usize) -> Self {
        Self {
            at,
            value: Value::Object(Vec::new()),
        }
    }

    /// Puts `value` where `path` leads, unless something that has no entries is in the way.
    fn set(&mut self, path: &str, value: &Self) {
        let (first, rest) = match path.split_once('.') {
            Some((first, rest)) => (first, Some(rest)),
            None => (path, None),
        };
        let place = match &mut self.value {
            Value::Object(entries) => {
                let known = entries.iter().rposition(|(key, _)| key == first);
                let index = known.unwrap_or(entries.len());
                if known.is_none() {
                    entries.push((first.to_owned(), Self::empty(value.at)));
                }
                &mut entries[index].1
            }
            Value::List(items) => {
                let Ok(index) = first.parse::<usize>() else {
                    return;
                };
                let index = index.min(items.len());
                if index == items.len() {
                    items.push(Self::empty(value.at));
                }
                &mut items[index]
            }
            Value::Text(_) | Value::True | Value::Other(_) => return,
        };
        match rest {
            Some(rest) => place.set(rest, value),
            None => *place = value.clone(),
        }
    }

    /// The items of a list, or of an object that stands for one: `{"length": 1, "0": …}`, which
    /// JavaScript goes through in the same way.
    #[must_use]
    pub fn numbered(&self) -> Vec<&Self> {
        let entries = self.entries().iter();
        let entries = entries.filter(|(key, _)| key.parse::<usize>().is_ok());
        let entries = entries.map(|(_, value)| value);
        self.items().iter().chain(entries).collect()
    }
}

/// Reads text that is known to be JSON.
struct Parser<'t> {
    text: &'t str,
    at: usize,
    /// How much of the original text came before this one.
    skipped: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    /// The next byte that is not blank.
    fn next(&mut self) -> Option<u8> {
        while self.peek().is_some_and(|byte| byte.is_ascii_whitespace()) {
            self.at += 1;
        }
        self.peek()
    }

    fn string(&mut self) -> String {
        let start = self.at;
        self.at += 1;
        while let Some(byte) = self.peek() {
            self.at += if byte == b'\\' { 2 } else { 1 };
            if byte == b'"' {
                break;
            }
        }
        let raw = self.text.get(start..self.at).unwrap_or_default();
        serde_json::from_str(raw).unwrap_or_default()
    }

    fn value(&mut self, depth: usize) -> Json {
        let first = self.next();
        let start = self.at;
        let value = match first {
            Some(b'"') => Value::Text(self.string()),
            Some(b'{') if depth < MAX_DEPTH => {
                let mut entries = Vec::new();
                self.at += 1;
                while let Some(byte) = self.next().filter(|byte| *byte != b'}') {
                    if byte == b'"' {
                        let key = self.string();
                        self.next();
                        self.at += 1;
                        entries.push((key, self.value(depth + 1)));
                    } else {
                        self.at += 1;
                    }
                }
                self.at += 1;
                Value::Object(entries)
            }
            Some(b'[') if depth < MAX_DEPTH => {
                let mut items = Vec::new();
                self.at += 1;
                while let Some(byte) = self.next().filter(|byte| *byte != b']') {
                    if byte == b',' {
                        self.at += 1;
                    } else {
                        items.push(self.value(depth + 1));
                    }
                }
                self.at += 1;
                Value::List(items)
            }
            _ => {
                self.at += 1;
                while self
                    .peek()
                    .is_some_and(|byte| !byte.is_ascii_whitespace() && !b",]}".contains(&byte))
                {
                    self.at += 1;
                }
                match self.text.get(start..self.at) {
                    Some("true") => Value::True,
                    other => Value::Other(other.unwrap_or_default().to_owned()),
                }
            }
        };
        Json {
            at: start + self.skipped,
            value,
        }
    }
}

/// Where the lines of a text start, so that placing many findings in it stays cheap.
#[derive(Debug, Clone)]
pub struct Lines(Vec<usize>);

impl Lines {
    /// The lines of `text`.
    #[must_use]
    pub fn new(text: &str) -> Self {
        let breaks = text.bytes().enumerate().filter(|(_, byte)| *byte == b'\n');
        let mut starts = vec![0];
        starts.extend(breaks.map(|(at, _)| at + 1));
        Self(starts)
    }

    /// The place of the byte `at` in the file `path`.
    #[must_use]
    pub fn locate(&self, path: &str, at: usize) -> Location {
        let line = self.0.partition_point(|start| *start <= at);
        let start = line.checked_sub(1).map_or(0, |index| self.0[index]);
        Location {
            file: path.to_owned(),
            line,
            column: at - start + 1,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn values_know_where_they_are() {
        let text = "\u{feff}{ // one\n  \"a\": [1, \"x\\n\\u00e9 // y\", true,],\n  \"a b\": {\"c\": \"\u{e9}\", \"c\": null}, /* \u{e9} */ \"d\": false\n}\n";
        let json = Json::parse(text).unwrap();
        let found = &json.get("a").unwrap().items()[1];
        assert_eq!(found.text(), Some("x\n\u{e9} // y"));
        assert!(text[found.at..].starts_with("\"x\\n"));
        assert_eq!(json.get("a").unwrap().items()[2].value, Value::True);
        assert_eq!(json.get("a b").unwrap().text_of("c"), None);
        assert_eq!(
            json.get("a b").unwrap().entries()[0].1.text(),
            Some("\u{e9}")
        );
        assert!(!json.is_true("d"));
        let last = json.get("d").unwrap().at;
        assert!(text[last..].starts_with("false"));
        let place = Lines::new(text).locate("f", last);
        assert_eq!(
            (place.line, &text[..last].lines().last().unwrap().len() + 1),
            (3, place.column)
        );
        assert_eq!(Lines::new(text).locate("f", 0).column, 1);
    }

    #[test]
    fn a_key_with_dots_names_a_value_further_inside() {
        let read = |text: &str| Json::parse(text).unwrap().expanded(None).unwrap();
        let text_at = |json: &Json, path: &[&str]| {
            let mut at = json;
            for key in path {
                at = match key.parse::<usize>() {
                    Ok(index) => at.numbered()[index],
                    Err(_) => at.get(key).unwrap(),
                };
            }
            at.text().unwrap().to_owned()
        };
        for (text, path, value) in [
            (r#"{"a.b.c": "x", "a": {}, "a.b.c": "y"}"#, ["a", "0"], None),
            (r#"{"a.b": "x", "a.c": "y"}"#, ["a", "b"], Some("x")),
            (r#"{"a": {"b": "x"}, "a.b": "y"}"#, ["a", "b"], Some("y")),
            (r#"{"a.b": "y", "a": {"b": "x"}}"#, ["a", "b"], Some("x")),
            (r#"{"a": ["x"], "a.0": "y"}"#, ["a", "0"], Some("y")),
            (r#"{"a": ["x"], "a.9": "y"}"#, ["a", "1"], Some("y")),
            (r#"{"a.length": 1, "a.0": "y"}"#, ["a", "0"], Some("y")),
            // Of equal keys the last counts, but in the place of the first.
            (
                r#"{"a": ["x"], "a.0": "y", "a": ["z"]}"#,
                ["a", "0"],
                Some("y"),
            ),
            // Nothing can be inside of a text.
            (
                r#"{"a": "x", "a.b": "y", "b": {"c": "z"}}"#,
                ["b", "c"],
                Some("z"),
            ),
        ] {
            let json = read(text);
            if let Some(value) = value {
                assert_eq!(text_at(&json, &path), value, "{text}");
            } else {
                assert!(json.get("a").unwrap().entries().is_empty(), "{text}");
            }
        }
        let settings = Json::parse(r#"{"b.c": 1, "a.b": "x", "ab.c": 2}"#).unwrap();
        let only = settings.expanded(Some("a")).unwrap();
        assert_eq!(only.entries().len(), 1);
        assert_eq!(text_at(&only, &["a", "b"]), "x");
        let many = (0..300).map(|index| format!("\"a.{index}\": 1"));
        let many = many.collect::<Vec<_>>().join(",");
        // The values inside one another would be too many for the stack.
        let deep = format!("\"a{}\": 1", ".b".repeat(1_000_000));
        for keys in [many, deep] {
            let settings = Json::parse(&format!("{{{keys}}}")).unwrap();
            assert!(settings.expanded(None).is_err());
            assert!(settings.expanded(Some("b")).is_ok());
        }
    }

    #[test]
    fn settings_are_laid_over_others_entry_by_entry() {
        let below = r#"{"a": {"x": "1", "y": "2"}, "b": ["3", "4"], "c": "5", "c": "6"}"#;
        let above = r#"{"d": "7", "b": ["8"], "a": {"y": "9"}}"#;
        let below = Json::parse(below).unwrap();
        let above = Json::parse_from(above, 1000).unwrap();
        let merged = below.merged(&above);
        let keys = merged.entries().iter().map(|(key, _)| key.as_str());
        assert_eq!(keys.collect::<Vec<_>>(), ["a", "b", "c", "d"]);
        let a = merged.get("a").unwrap();
        assert_eq!((a.text_of("x"), a.text_of("y")), (Some("1"), Some("9")));
        assert_eq!(merged.get("b").unwrap().items().len(), 1);
        assert_eq!(merged.text_of("c"), Some("6"));
        // Each value still knows which text it is from.
        assert!(a.get("x").unwrap().at < 1000 && a.get("y").unwrap().at > 1000);
        assert_eq!(below.merged(&a.entries()[0].1).text(), Some("1"));
    }

    #[test]
    fn a_comment_that_programs_end_in_different_places_is_refused() {
        for (end, is_clear) in [
            ("\n", true),
            ("\r\n", true),
            ("\r", false),
            ("\u{2028}", false),
            ("\u{2029}", false),
        ] {
            let text = format!("{{ // one{end} \"a\": 1, // two\n \"b\": 2 }}");
            let json = Json::parse(&text);
            assert_eq!(json.is_ok(), is_clear, "{end:?}");
            if let Ok(json) = json {
                assert_eq!(json.entries().len(), 2);
            }
        }
    }

    #[test]
    fn deep_or_broken_text_is_refused() {
        for text in ["", "{", "[}", "{\"a\": }", "\"\\ud80\""] {
            assert!(Json::parse(text).is_err(), "{text}");
        }
        let half = Json::parse(r#"{"a": "\ud83d", "b": "x"}"#).unwrap();
        assert_eq!(half.text_of("a"), Some("\u{fffd}"));
        assert_eq!(half.text_of("b"), Some("x"));
        assert!(Json::parse(&"[".repeat(100_000)).is_err());
        let deep = format!("{}{}", "[".repeat(120), "]".repeat(120));
        assert!(Json::parse(&deep).is_ok());
    }
}
