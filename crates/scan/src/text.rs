//! Human-readable output.
//!
//! Every string that comes from the scanned repository (file names, job and step names, server
//! names, messages built from them) is escaped before it reaches the terminal, so a hostile
//! repository cannot inject terminal escape sequences or forge extra lines of output.

use std::{borrow::Cow, fmt::Write as _};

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

/// The report as plain text: one block per finding, then a summary line.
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
    for error in &report.errors {
        let _ = writeln!(
            out,
            "ERROR    could not analyze {}: {}\n",
            escape(&error.file),
            escape(&error.message)
        );
    }
    let count = |name: &str| report.summary.get(name).copied().unwrap_or_default();
    let _ = writeln!(
        out,
        "{} critical, {} high, {} medium, {} low in {} files",
        count("critical"),
        count("high"),
        count("medium"),
        count("low"),
        report.files_scanned,
    );
    out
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
