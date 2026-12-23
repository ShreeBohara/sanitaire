//! A small YAML tree with source positions, so every finding can point at a line.
//!
//! Parsing uses `saphyr`, a YAML 1.2 parser, so GitHub's `on:` key stays the string `on` rather
//! than turning into the boolean YAML 1.1 would make it.

use std::collections::HashMap;

use saphyr::{LoadableYamlNode, MarkedYaml, Scalar, YamlData};
use saphyr_parser::{Event, Parser, Tag};

/// How deep lists and mappings may nest. The library calls itself once for each level. GitHub takes
/// no more than 50 levels in a workflow and 100 in an action:
/// <https://github.com/actions/runner/blob/main/src/Sdk/WorkflowParser/ParseOptions.cs>.
const MAX_DEPTH: usize = 256;

/// The most memory that copies of values may take, in bytes. The library makes one for each anchor and
/// one for each alias, so anchors in each other's values multiply what is in them.
const MAX_COPIES: usize = 64 << 20;

/// About the memory that a value takes besides its text.
const VALUE: usize = 128;

/// A YAML node and where it starts (1-based line and column).
#[derive(Debug, Clone, PartialEq)]
pub struct Node {
    /// The value.
    pub value: Value,
    /// 1-based line.
    pub line: usize,
    /// 1-based column.
    pub column: usize,
}

/// A YAML value. Scalars other than null, booleans and strings are kept as their text.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// `null` or an empty value.
    Null,
    /// A boolean.
    Bool(bool),
    /// A string, or any other scalar as written.
    Str(String),
    /// A sequence.
    Seq(Vec<Node>),
    /// A mapping, in document order.
    Map(Vec<Entry>),
}

/// One key of a mapping, with the key's own position.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    /// The key, rendered as a string.
    pub key: String,
    /// 1-based line of the key.
    pub line: usize,
    /// 1-based column of the key.
    pub column: usize,
    /// The value.
    pub value: Node,
}

static EMPTY_MAP: &[Entry] = &[];
static EMPTY_SEQ: &[Node] = &[];

impl Node {
    /// The value under `key`, if this is a mapping that has it.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&Node> {
        self.entries()
            .iter()
            .find(|entry| entry.key == key)
            .map(|entry| &entry.value)
    }

    /// The entries of a mapping (empty for anything else).
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        match &self.value {
            Value::Map(entries) => entries,
            _ => EMPTY_MAP,
        }
    }

    /// The items of a sequence (empty for anything else).
    #[must_use]
    pub fn items(&self) -> &[Node] {
        match &self.value {
            Value::Seq(items) => items,
            _ => EMPTY_SEQ,
        }
    }

    /// The text of a scalar: strings as they are, booleans as `true`/`false`, null as nothing.
    #[must_use]
    pub fn text(&self) -> Option<String> {
        match &self.value {
            Value::Str(text) => Some(text.clone()),
            Value::Bool(flag) => Some(flag.to_string()),
            Value::Null | Value::Seq(_) | Value::Map(_) => None,
        }
    }

    /// Every scalar string anywhere below this node, with its node.
    pub fn strings(&self) -> Vec<(&str, &Node)> {
        let mut found = Vec::new();
        self.collect_strings(&mut found);
        found
    }

    fn collect_strings<'a>(&'a self, found: &mut Vec<(&'a str, &'a Node)>) {
        match &self.value {
            Value::Str(text) => found.push((text, self)),
            Value::Seq(items) => items.iter().for_each(|item| item.collect_strings(found)),
            Value::Map(entries) => entries
                .iter()
                .for_each(|entry| entry.value.collect_strings(found)),
            Value::Null | Value::Bool(_) => {}
        }
    }
}

/// The length of a tag. The library writes it out at every value, also what `%TAG` says once.
fn length(tag: Option<&Tag>) -> usize {
    tag.map_or(0, |tag| tag.handle.len() + tag.suffix.len())
}

/// Checks that `text` stays within the limits, without building its values. An alias counts as what
/// it stands for.
fn check(text: &str) -> Result<(), String> {
    // The library reads the characters one by one as well.
    let mut parser = Parser::new_from_iter(text.chars());
    // Of each open list or mapping: its anchor, how deep the values in it go, and their size.
    let mut open = Vec::new();
    // Of each anchor: how deep its value goes, and its size.
    let mut anchors = HashMap::new();
    let mut copies = 0_usize;
    // The library says what is wrong with a text that breaks off.
    while let Some(Ok((event, _))) = parser.next_event() {
        let (anchor, depth, size) = match event {
            Event::SequenceStart(anchor, tag) | Event::MappingStart(anchor, tag) => {
                let tag = length(tag.as_deref());
                copies = copies.saturating_add(tag);
                open.push((anchor, 0, VALUE + tag));
                (0, 0, 0)
            }
            Event::SequenceEnd | Event::MappingEnd => match open.pop() {
                Some((anchor, depth, size)) => (anchor, depth + 1, size),
                None => break,
            },
            Event::Scalar(text, _, anchor, tag) => {
                let tag = length(tag.as_deref());
                copies = copies.saturating_add(tag);
                (anchor, 0, VALUE + text.len() + tag)
            }
            Event::Alias(anchor) => {
                let (depth, size) = anchors.get(&anchor).copied().unwrap_or_default();
                copies = copies.saturating_add(size);
                (0, depth, size)
            }
            _ => continue,
        };
        if open.len() + depth > MAX_DEPTH {
            return Err("nested too deeply to read".to_owned());
        }
        // Zero stands for no anchor.
        if anchor > 0 {
            anchors.insert(anchor, (depth, size));
            copies = copies.saturating_add(size);
        }
        if copies > MAX_COPIES {
            return Err("its anchors or tags copy too much to read".to_owned());
        }
        if let Some((_, deepest, total)) = open.last_mut() {
            *deepest = depth.max(*deepest);
            *total = size.saturating_add(*total);
        }
    }
    Ok(())
}

/// Parses the first document of `text`.
///
/// # Errors
/// Returns the parser's message if the YAML is malformed, or says which limit it goes over.
pub fn parse(text: &str) -> Result<Node, String> {
    check(text)?;
    let documents = MarkedYaml::load_from_str(text).map_err(|error| error.to_string())?;
    Ok(documents.first().map_or(
        Node {
            value: Value::Null,
            line: 1,
            column: 1,
        },
        convert,
    ))
}

fn convert(node: &MarkedYaml<'_>) -> Node {
    let value = match &node.data {
        YamlData::Value(scalar) => match scalar {
            Scalar::Null => Value::Null,
            Scalar::Boolean(flag) => Value::Bool(*flag),
            Scalar::Integer(number) => Value::Str(number.to_string()),
            Scalar::FloatingPoint(number) => Value::Str(number.to_string()),
            Scalar::String(text) => Value::Str(text.to_string()),
        },
        YamlData::Representation(text, _, _) => Value::Str(text.to_string()),
        YamlData::Sequence(items) => Value::Seq(items.iter().map(convert).collect()),
        YamlData::Mapping(entries) => Value::Map(
            entries
                .iter()
                .map(|(key, value)| Entry {
                    key: key_text(key),
                    line: key.span.start.line(),
                    column: key.span.start.col() + 1,
                    value: convert(value),
                })
                .collect(),
        ),
        YamlData::Tagged(_, inner) => convert(inner).value,
        YamlData::Alias(_) | YamlData::BadValue => Value::Null,
    };
    Node {
        value,
        line: node.span.start.line(),
        column: node.span.start.col() + 1,
    }
}

fn key_text(key: &MarkedYaml<'_>) -> String {
    match convert(key).value {
        Value::Str(text) => text,
        Value::Bool(flag) => flag.to_string(),
        Value::Null => String::new(),
        Value::Seq(_) | Value::Map(_) => "<complex key>".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn keeps_on_as_a_string_key_and_records_positions() {
        let node = parse("name: triage\non:\n  issues:\n    types: [opened]\n").unwrap();
        let on = node.get("on").unwrap();
        assert_eq!(on.line, 3);
        let types = on.get("issues").unwrap().get("types").unwrap();
        assert_eq!(types.items()[0].text().as_deref(), Some("opened"));
        assert_eq!(types.items()[0].line, 4);
    }

    #[test]
    fn malformed_yaml_is_an_error() {
        assert!(parse("a: [unclosed\n").is_err());
    }
}
