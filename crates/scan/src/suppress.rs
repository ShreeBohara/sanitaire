//! Suppressions: findings a person has accepted, each with a written reason.
//!
//! They live in one file at the root of the repository, `.sanitaire-scan.yml`, since the JSON
//! files that agents read cannot hold a comment:
//!
//! ```yaml
//! suppress:
//!   - rule: SAN101
//!     file: .github/workflows/triage.yml
//!     reason: It only adds labels, with a read-only token and no secrets.
//! ```
//!
//! A suppressed finding stays in the report with its reason, and in the counts. It only stops
//! failing the scan.
//!
//! Whoever writes a start-up command decides what most of its finding says. So to accept one, all
//! of the message has to be written down.

use crate::{
    report::{COMMAND, Finding, RULES},
    yaml::{self, Entry, Node},
};

/// Where suppressions are written.
pub const FILE: &str = ".sanitaire-scan.yml";

/// One accepted finding, or several of the same rule in one file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Suppression {
    /// The rule.
    pub rule: String,
    /// The file it is about, relative to the root.
    pub file: String,
    /// Text the finding's message must contain, to accept one of several.
    pub contains: Option<String>,
    /// The finding's whole message.
    pub message: Option<String>,
    /// Why it is accepted.
    pub reason: String,
    /// The line it is written on.
    pub line: usize,
}

impl Suppression {
    /// Whether it covers `finding`.
    #[must_use]
    pub fn covers(&self, finding: &Finding) -> bool {
        self.rule == finding.rule
            && self.file == finding.location.file
            && self
                .contains
                .as_ref()
                .is_none_or(|text| finding.message.contains(text))
            && self
                .message
                .as_ref()
                .is_none_or(|text| finding.message == *text)
    }
}

/// Reads the suppression file. An entry that is not complete is not applied, and is a problem.
#[must_use]
pub fn parse(source: &str) -> (Vec<Suppression>, Vec<String>) {
    let root = match yaml::parse(source) {
        Ok(root) => root,
        Err(message) => return (Vec::new(), vec![message]),
    };
    let mut problems = root
        .entries()
        .iter()
        .filter(|entry| entry.key != "suppress")
        .map(|entry| format!("line {}: unknown key `{}`", entry.line, entry.key))
        .collect::<Vec<_>>();
    let entries = root.get("suppress");
    if entries.is_none_or(|entries| !matches!(entries.value, yaml::Value::Seq(_))) {
        problems.push("expected a list under `suppress:`".to_owned());
    }
    let mut found = Vec::new();
    for entry in entries.map(Node::items).unwrap_or_default() {
        match suppression(entry) {
            Ok(suppression) => found.push(suppression),
            Err(problem) => problems.push(format!("line {}: {problem}", entry.line)),
        }
    }
    (found, problems)
}

fn suppression(entry: &Node) -> Result<Suppression, String> {
    let known = ["rule", "file", "contains", "message", "reason"];
    if let Some(Entry { key, .. }) = entry
        .entries()
        .iter()
        .find(|entry| !known.contains(&entry.key.as_str()))
    {
        return Err(format!("unknown key `{key}`"));
    }
    let field = |key: &str| {
        entry
            .get(key)
            .and_then(Node::text)
            .map(|text| text.trim().to_owned())
            .filter(|text| !text.is_empty())
    };
    let required = |key: &str| field(key).ok_or_else(|| format!("a suppression needs a `{key}`"));
    let rule = required("rule")?;
    if !RULES.iter().any(|known| known.id == rule) {
        return Err(format!("there is no rule `{rule}`"));
    }
    let optional = |key: &str| match field(key) {
        None if entry.get(key).is_some() => Err(format!("`{key}` is empty")),
        text => Ok(text),
    };
    let message = optional("message")?;
    if rule == COMMAND && message.is_none() {
        return Err(format!(
            "a suppression of {COMMAND} needs a `message`: all that the finding says, such as \
             `message: |-` with the text on the next line"
        ));
    }
    Ok(Suppression {
        rule,
        file: required("file")?.trim_start_matches("./").to_owned(),
        contains: optional("contains")?,
        message,
        reason: required("reason")?,
        line: entry.line,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Location;

    #[test]
    fn a_suppression_needs_a_rule_a_file_and_a_reason() {
        let (found, problems) = parse(
            "suppress:\n  - rule: SAN101\n    file: ./a.yml\n    reason: Read-only.\n  - rule: SAN101\n    file: a.yml\n  - rule: SAN999\n    file: a.yml\n    reason: x\n  - rule: SAN101\n    file: a.yml\n    reason: '  '\n  - rule: SAN101\n    file: a.yml\n    reason: x\n    lines: 3\n",
        );
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].file, "a.yml");
        assert_eq!(
            problems,
            [
                "line 5: a suppression needs a `reason`",
                "line 7: there is no rule `SAN999`",
                "line 10: a suppression needs a `reason`",
                "line 13: unknown key `lines`",
            ]
        );
        assert_eq!(parse("suppres: []\n").1.len(), 2);
        assert_eq!(parse("a: [\n").1.len(), 1);
    }

    #[test]
    fn a_whole_message_is_compared_exactly() {
        let entry = |rule: &str, rest: &str| {
            parse(&format!(
                "suppress:\n  - rule: {rule}\n    file: a.json\n    reason: x\n{rest}"
            ))
        };
        // A message has quotes, colons and the like in it, which mean nothing in such a block.
        let message = r#"It runs, "once": 'a' # b: `x "\t" ${Y} & z`."#;
        let block = format!("    message: |-\n      {message}\n");
        for rule in [COMMAND, "SAN204"] {
            let (found, problems) = entry(rule, &block);
            assert!(problems.is_empty(), "{problems:?}");
            for (text, is_covered) in [
                (message.to_owned(), true),
                (format!("{message} "), false),
                (format!("It is new. {message}"), false),
                (message.replace("b: ", ""), false),
            ] {
                let location = Location {
                    file: "a.json".to_owned(),
                    line: 1,
                    column: 1,
                };
                let finding = Finding::new(COMMAND, text, location, Vec::new());
                let finding = Finding { rule, ..finding };
                assert_eq!(found[0].covers(&finding), is_covered, "{}", finding.message);
            }
        }
        // What the end of a message says is up to whoever wrote the command.
        for rest in ["", "    contains: '`x`.'\n"] {
            let (found, problems) = entry(COMMAND, rest);
            assert!(found.is_empty());
            assert_eq!(
                problems,
                [
                    "line 2: a suppression of SAN205 needs a `message`: all that the finding says, \
                     such as `message: |-` with the text on the next line"
                ]
            );
            assert_eq!(entry("SAN204", rest).0.len(), 1);
        }
        let empty = entry("SAN204", "    message: ' '\n");
        assert_eq!(empty.1, ["line 2: `message` is empty"]);
    }
}
