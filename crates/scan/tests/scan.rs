//! End-to-end tests: scan each fixture repository and compare the report with the committed
//! expectation, check the attack paths the rules exist for, and validate the SARIF output.
//! Set `SANITAIRE_BLESS=1` to rewrite the expectations after an intended change.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{fs, path::PathBuf};

use sanitaire_scan::{Options, Report, Severity, sarif, scan};
use serde_json::Value;

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn report(name: &str) -> Report {
    scan(&fixtures().join(name), &Options::default()).unwrap()
}

fn rules(report: &Report) -> Vec<(&'static str, Severity)> {
    report
        .findings
        .iter()
        .map(|finding| (finding.rule, finding.severity))
        .collect()
}

#[test]
fn reports_match_their_expectations() {
    for name in ["adk", "clinejection", "safe", "workspace"] {
        let actual = serde_json::to_value(report(name)).unwrap();
        let path = fixtures().join(format!("{name}.expected.json"));
        if std::env::var_os("SANITAIRE_BLESS").is_some() {
            let text = serde_json::to_string_pretty(&actual).unwrap() + "\n";
            fs::write(&path, text).unwrap();
            continue;
        }
        let expected: Value =
            serde_json::from_str(&fs::read_to_string(&path).unwrap_or_else(|_| {
                panic!("{} is missing: run with SANITAIRE_BLESS=1", path.display())
            }))
            .unwrap();
        assert_eq!(
            actual, expected,
            "{name}: report changed; rerun with SANITAIRE_BLESS=1 if intended"
        );
    }
}

#[test]
fn finds_the_clinejection_chain() {
    let report = report("clinejection");
    let found = rules(&report);
    for expected in [
        ("SAN105", Severity::Critical),
        ("SAN103", Severity::High),
        ("SAN104", Severity::High),
        ("SAN102", Severity::High),
        ("SAN101", Severity::Medium),
        ("SAN107", Severity::Medium),
    ] {
        assert!(
            found.contains(&expected),
            "missing {expected:?} in {found:?}"
        );
    }
    let chain = report
        .findings
        .iter()
        .find(|finding| finding.rule == "SAN105")
        .unwrap();
    let nodes = chain
        .path
        .iter()
        .map(|hop| hop.node.as_str())
        .collect::<Vec<_>>();
    assert_eq!(nodes[0], "feed://github/issues");
    assert!(nodes.contains(&"ci_cache://github/actions-cache/default-branch"));
    let reached = chain
        .reaches
        .iter()
        .map(|hop| hop.node.as_str())
        .collect::<Vec<_>>();
    assert!(reached.contains(&"credential://github/secrets/NPM_RELEASE_TOKEN"));
    assert_eq!(report.worst(), Some(Severity::Critical));
}

#[test]
fn finds_the_agent_to_agent_chain() {
    let report = report("adk");
    let escalation = report
        .findings
        .iter()
        .find(|finding| finding.rule == "SAN106")
        .unwrap();
    assert_eq!(escalation.severity, Severity::Critical);
    assert_eq!(
        escalation.location.file,
        ".github/workflows/gemini-dispatch.yml"
    );
    let nodes = escalation
        .path
        .iter()
        .map(|hop| hop.node.as_str())
        .collect::<Vec<_>>();
    assert_eq!(nodes[0], "feed://github/pull_request_target");
    assert!(nodes.contains(&"channel://github/comments"));
    let reached = escalation
        .reaches
        .iter()
        .map(|hop| hop.node.as_str())
        .collect::<Vec<_>>();
    assert!(reached.contains(&"credential://github/secrets/GCP_SA_KEY"));
    // The dispatch job is gated on author association, so it is not reported as directly exposed.
    assert!(!report.findings.iter().any(|finding| {
        finding.rule == "SAN101" && finding.location.file.ends_with("gemini-dispatch.yml")
    }));
}

#[test]
fn finds_workspace_misconfigurations_without_leaking_secrets() {
    let report = report("workspace");
    let found = rules(&report);
    assert!(found.contains(&("SAN201", Severity::Medium)));
    assert_eq!(
        found.iter().filter(|(rule, _)| *rule == "SAN202").count(),
        3
    );
    assert_eq!(
        found.iter().filter(|(rule, _)| *rule == "SAN203").count(),
        3
    );
    assert_eq!(
        found.iter().filter(|(rule, _)| *rule == "SAN204").count(),
        2
    );
    let json = serde_json::to_string(&report).unwrap();
    for secret in [
        "Tr0ub4dor-staging",
        "EXAMPLEexampleEXAMPLE",
        "hunter2hunter",
    ] {
        assert!(!json.contains(secret), "the report leaked {secret}");
    }
}

#[test]
fn a_safely_configured_agent_has_no_findings() {
    assert!(report("safe").findings.is_empty());
}

#[test]
fn sarif_output_validates_against_the_sarif_schema() {
    let schema: Value = serde_json::from_str(
        &fs::read_to_string(
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/schema/sarif-2.1.0.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let validator = jsonschema::validator_for(&schema).unwrap();
    for name in ["adk", "clinejection", "safe", "workspace"] {
        let log = sarif::to_sarif(&report(name));
        let errors = validator
            .iter_errors(&log)
            .map(|error| format!("{} at {}", error, error.instance_path()))
            .collect::<Vec<_>>();
        assert!(errors.is_empty(), "{name}: {errors:#?}");
        let results = log["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), report(name).findings.len());
    }
}
