//! JSON whose values know where they are, for findings about one entry among many.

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
    /// `false`, `null` or a number.
    Other,
}

impl Json {
    /// Reads `text` as [`config::parse_json`] does.
    ///
    /// # Errors
    /// Returns the parser's message if the text is not JSON.
    pub fn parse(text: &str) -> Result<Self, String> {
        config::parse_json(text)?;
        let strict = text.strip_prefix('\u{feff}').unwrap_or(text);
        let clean = String::from_utf8(config::without_comments(strict))
            .map_err(|error| error.to_string())?;
        let mut parser = Parser {
            text: &clean,
            at: 0,
            skipped: text.len() - strict.len(),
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
                    _ => Value::Other,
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
    fn deep_or_broken_text_is_refused() {
        for text in ["", "{", "[}", "{\"a\": }", "\"\\ud800\""] {
            assert!(Json::parse(text).is_err(), "{text}");
        }
        assert!(Json::parse(&"[".repeat(100_000)).is_err());
        let deep = format!("{}{}", "[".repeat(120), "]".repeat(120));
        assert!(Json::parse(&deep).is_ok());
    }
}
