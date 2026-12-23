//! SARIF 2.1.0 output for GitHub code scanning. Each attack path becomes a code flow, so GitHub
//! can show the steps from the untrusted trigger to the exposed authority.

use serde_json::{Value, json};

use crate::report::{Finding, Location, RULES, Report, Severity};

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

/// `text` as a message. SARIF turns `[text](address)` into a link, and parts of a message come from
/// the repository, so this breaks up what looks like one.
fn message(text: &str) -> Value {
    json!({ "text": text.replace("](", "] (") })
}

fn physical(location: &Location) -> Value {
    json!({
        "physicalLocation": {
            "artifactLocation": { "uri": location.file, "uriBaseId": "%SRCROOT%" },
            "region": { "startLine": location.line, "startColumn": location.column },
        }
    })
}

fn result(finding: &Finding) -> Value {
    let rule_index = RULES
        .iter()
        .position(|rule| rule.id == finding.rule)
        .unwrap_or_default();
    let mut result = json!({
        "ruleId": finding.rule,
        "ruleIndex": rule_index,
        "level": level(finding.severity),
        "message": message(&finding.message),
        "locations": [physical(&finding.location)],
        "properties": { "severity": finding.severity },
    });
    let steps = finding
        .path
        .iter()
        .filter_map(|hop| {
            hop.location.as_ref().map(|location| {
                let mut step = physical(location);
                step["message"] = message(&hop.label);
                json!({ "location": step })
            })
        })
        .collect::<Vec<_>>();
    if steps.len() >= 2 {
        result["codeFlows"] = json!([{ "threadFlows": [{ "locations": steps }] }]);
    }
    result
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
    let mut results = report.findings.iter().map(result).collect::<Vec<_>>();
    if !report.suppressed.is_empty() {
        // An empty list says a result is not suppressed. SARIF wants it on all results or none.
        for result in &mut results {
            result["suppressions"] = json!([]);
        }
        results.extend(report.suppressed.iter().map(|accepted| {
            let mut result = result(&accepted.finding);
            result["suppressions"] = json!([{
                "kind": "external",
                "status": "accepted",
                "justification": accepted.reason,
            }]);
            result
        }));
    }
    let errors = report.errors.iter().map(|error| {
        json!({
            "level": "error",
            "message": message(&format!("Could not analyze {}: {}", error.file, error.message)),
            "locations": [{ "physicalLocation": {
                "artifactLocation": { "uri": error.file, "uriBaseId": "%SRCROOT%" },
            }}],
        })
    });
    let notes = report.notes.iter().map(|note| {
        json!({
            "level": "note",
            "message": message(&note.message),
            "locations": [physical(&note.location)],
        })
    });
    let notifications = errors.chain(notes).collect::<Vec<_>>();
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
            "invocations": [{
                "executionSuccessful": report.unread() == 0,
                "toolExecutionNotifications": notifications,
            }],
            "originalUriBaseIds": { "%SRCROOT%": { "uri": "./" } },
            "results": results,
        }],
    })
}
