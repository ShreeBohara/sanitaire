//! Human-readable output.
//!
//! Every string that comes from the scanned repository (file names, job and step names, server
//! names, messages built from them) is escaped before it reaches the terminal, so a hostile
//! repository cannot inject terminal escape sequences or forge extra lines of output.

use std::{borrow::Cow, collections::BTreeMap, fmt::Write as _};

use crate::report::{Report, rule};

/// `text` with control characters (C0, DEL, C1) and bidirectional overrides escaped as `\u{..}`.
#[must_use]
pub fn escape(text: &str) -> Cow<'_, str> {
    let unsafe_char =
        |c: char| c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
    if !text.chars().any(unsafe_char) {
        return Cow::Borrowed(text);
    }
    Cow::Owned(
        text.chars()
            .map(|c| {
                if unsafe_char(c) {
                    format!("\\u{{{:x}}}", u32::from(c))
                } else {
                    c.to_string()
                }
            })
            .collect(),
    )
}

/// The report as plain text: one block per finding, then what was suppressed or not
/// followed, then a summary.
#[must_use]
pub fn render(report: &Report) -> String {
    let mut out = String::new();
    for finding in &report.findings {
        let _ = writeln!(
            out,
            "{:<8} {} {}  {}:{}:{}",
            finding.severity.name().to_ascii_uppercase(),
            finding.rule,
            finding.name,
            escape(&finding.location.file),
            finding.location.line,
            finding.location.column,
        );
        let _ = writeln!(out, "  {}", escape(&finding.message));
        if finding.path.len() > 1 {
            let path = finding
                .path
                .iter()
                .map(|hop| escape(&hop.label))
                .collect::<Vec<_>>()
                .join("\n      → ");
            let _ = writeln!(out, "  path: {path}");
        }
        if !finding.reaches.is_empty() {
            let reaches = finding
                .reaches
                .iter()
                .map(|hop| escape(&hop.label))
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(out, "  reaches: {reaches}");
        }
        let _ = writeln!(out, "  fix:  {}\n", rule(finding.rule).help);
    }
    for accepted in &report.suppressed {
        let finding = &accepted.finding;
        let _ = writeln!(
            out,
            "SUPPRESSED {} {} ({})  {}:{}:{}\n  reason: {}\n",
            finding.rule,
            finding.name,
            finding.severity.name(),
            escape(&finding.location.file),
            finding.location.line,
            finding.location.column,
            escape(&accepted.reason),
        );
    }
    for note in &report.notes {
        let _ = writeln!(
            out,
            "NOTE     {}:{}  {}",
            escape(&note.location.file),
            note.location.line,
            escape(&note.message),
        );
    }
    if !report.notes.is_empty() {
        out.push('\n');
    }
    let total = |counts: &BTreeMap<&str, usize>| {
        ["critical", "high", "medium", "low"]
            .map(|name| format!("{} {name}", counts.get(name).copied().unwrap_or_default()))
            .join(", ")
    };
    let _ = write!(
        out,
        "{} in {} files",
        total(&report.summary),
        report.files_scanned
    );
    if !report.suppressed.is_empty() {
        let _ = write!(
            out,
            "; {} suppressed ({})",
            report.suppressed.len(),
            total(&report.suppressed_summary)
        );
    }
    out.push('\n');
    if report.unread() > 0 {
        let _ = writeln!(
            out,
            "INCOMPLETE: {} could not be analyzed, so this is not a clean result",
            files(report.unread())
        );
    }
    if report.files_scanned == 0 {
        let _ = writeln!(
            out,
            "Nothing to analyze: no workflows, agent settings or MCP configurations here. Is this \
             the root of a repository?"
        );
    }
    out
}

fn files(count: usize) -> String {
    format!("{count} file{}", if count == 1 { "" } else { "s" })
}

#[cfg(test)]
mod tests {
    use super::escape;

    #[test]
    fn escapes_terminal_control_and_bidi_characters() {
        assert_eq!(escape("plain › text"), "plain › text");
        assert_eq!(escape("job\u{1b}[2Jname"), "job\\u{1b}[2Jname");
        assert_eq!(escape("line\nCRITICAL fake"), "line\\u{a}CRITICAL fake");
        assert_eq!(escape("evil\u{202e}txt"), "evil\\u{202e}txt");
        assert_eq!(escape("c1\u{9b}31m"), "c1\\u{9b}31m");
    }
}
