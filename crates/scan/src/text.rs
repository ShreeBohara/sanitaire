//! Human-readable output.

use std::fmt::Write as _;

use crate::report::{Report, rule};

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
            finding.location.file,
            finding.location.line,
            finding.location.column,
        );
        let _ = writeln!(out, "  {}", finding.message);
        if finding.path.len() > 1 {
            let path = finding
                .path
                .iter()
                .map(|hop| hop.label.as_str())
                .collect::<Vec<_>>()
                .join("\n      → ");
            let _ = writeln!(out, "  path: {path}");
        }
        if !finding.reaches.is_empty() {
            let reaches = finding
                .reaches
                .iter()
                .map(|hop| hop.label.as_str())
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
            error.file, error.message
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
