//! SARIF 2.1.0 output for GitHub code scanning. Each attack path becomes a code flow, so GitHub
//! can show the steps from the untrusted trigger to the exposed authority.

use serde_json::{Value, json};

use crate::report::{Location, RULES, Report, Severity};

fn level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low => "note",
    }
}

/// GitHub maps this score to its own critical/high/medium/low scale.
fn security_severity(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "9.5",
        Severity::High => "8.0",
        Severity::Medium => "5.5",
        Severity::Low => "3.0",
    }
}

fn physical(location: &Location) -> Value {
    json!({
        "physicalLocation": {
            "artifactLocation": { "uri": location.file, "uriBaseId": "%SRCROOT%" },
            "region": { "startLine": location.line, "startColumn": location.column },
        }
    })
}

/// The report as a SARIF 2.1.0 log.
#[must_use]
pub fn to_sarif(report: &Report) -> Value {
    let rules = RULES
        .iter()
        .map(|rule| {
            let references = rule
                .references
                .iter()
                .map(|url| format!("- <{url}>"))
                .collect::<Vec<_>>()
                .join("\n");
            json!({
                "id": rule.id,
                "name": rule.name,
                "shortDescription": { "text": rule.summary },
                "fullDescription": { "text": rule.summary },
                "help": {
                    "text": rule.help,
                    "markdown": format!("{}\n\n**References**\n\n{references}", rule.help),
                },
                "defaultConfiguration": { "level": level(rule.severity) },
                "properties": {
                    "tags": ["security", "ai-agents", "supply-chain"],
                    "security-severity": security_severity(rule.severity),
                    "precision": "high",
                },
            })
        })
        .collect::<Vec<_>>();
    let results = report
        .findings
        .iter()
        .map(|finding| {
            let rule_index = RULES
                .iter()
                .position(|rule| rule.id == finding.rule)
                .unwrap_or_default();
            let mut result = json!({
                "ruleId": finding.rule,
                "ruleIndex": rule_index,
                "level": level(finding.severity),
                "message": { "text": finding.message },
                "locations": [physical(&finding.location)],
                "properties": { "severity": finding.severity },
            });
            let steps = finding
                .path
                .iter()
                .filter_map(|hop| {
                    hop.location.as_ref().map(|location| {
                        let mut step = physical(location);
                        step["message"] = json!({ "text": hop.label });
                        json!({ "location": step })
                    })
                })
                .collect::<Vec<_>>();
            if steps.len() >= 2 {
                result["codeFlows"] = json!([{ "threadFlows": [{ "locations": steps }] }]);
            }
            result
        })
        .collect::<Vec<_>>();
    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "sanitaire",
                    "semanticVersion": report.version,
                    "rules": rules,
                }
            },
            "originalUriBaseIds": { "%SRCROOT%": { "uri": "./" } },
            "results": results,
        }],
    })
}
