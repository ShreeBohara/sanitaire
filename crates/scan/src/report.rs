//! Findings, the rule catalog, and the JSON report with its attack graph.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::suppress::{self, Suppression};

/// How bad a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Hygiene; no attack path on its own.
    Low,
    /// A weakness that becomes part of an attack path.
    Medium,
    /// An attack path that needs one more condition.
    High,
    /// A complete attack path from untrusted input to authority.
    Critical,
}

impl Severity {
    /// Parses `low`, `medium`, `high` or `critical`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.to_ascii_lowercase().as_str() {
            "low" => Some(Self::Low),
            "medium" => Some(Self::Medium),
            "high" => Some(Self::High),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }

    /// Lowercase name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

/// A rule in the catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Rule {
    /// Stable identifier, e.g. `SAN105`.
    pub id: &'static str,
    /// Short kebab-case name.
    pub name: &'static str,
    /// Default severity; some findings are raised above it.
    pub severity: Severity,
    /// One sentence on what the rule detects.
    pub summary: &'static str,
    /// What to do about it.
    pub help: &'static str,
    /// Incidents and write-ups the rule is based on.
    pub references: &'static [&'static str],
}

/// Every rule `sanitaire scan` applies.
pub const RULES: &[Rule] = &[
    Rule {
        id: "SAN101",
        name: "agent-on-untrusted-trigger",
        severity: Severity::Medium,
        summary: "An AI agent runs on an event any GitHub user can cause, so everything it reads from the event is attacker-controlled.",
        help: "Run agents on untrusted events only with read-only tokens, no secrets beyond the model key, and no shell. Or let only a maintainer start it: `workflow_dispatch`; `types: [labeled]` with `if: github.event.label.name == 'run-agent'` (a label no issue template applies); or an `if:` that requires the comment's `author_association` to be OWNER, MEMBER or COLLABORATOR.",
        references: &[
            "https://adnanthekhan.com/posts/clinejection/",
            "https://securitylab.github.com/resources/github-actions-preventing-pwn-requests/",
        ],
    },
    Rule {
        id: "SAN102",
        name: "untrusted-text-in-agent-prompt",
        severity: Severity::High,
        summary: "Attacker-controlled event text (an issue title, a comment, a branch name) is interpolated into an agent's prompt or command line.",
        help: "Do not interpolate event text into prompts. Let the agent fetch the issue through a tool, treat it as data, and keep authority out of the job.",
        references: &[
            "https://adnanthekhan.com/posts/clinejection/",
            "https://github.com/cline/cline/security/advisories/GHSA-9ppg-jx86-fqw7",
        ],
    },
    Rule {
        id: "SAN103",
        name: "exposed-agent-with-authority",
        severity: Severity::High,
        summary: "An agent exposed to untrusted input can reach secrets or a GITHUB_TOKEN with write access.",
        help: "Remove every secret except the model key from the agent's job, set `permissions:` to read-only, and move privileged work to a separate job that does not consume the agent's output unchecked.",
        references: &[
            "https://decrypt.co/370238/claude-code-vulnerability-attackers-steal-credentials-github-microsoft",
            "https://www.pillar.security/blog/ill-just-call-you-agent-to-agent-privilege-boundary-failures-in-ci-cd-on-googles-adk-repository",
        ],
    },
    Rule {
        id: "SAN104",
        name: "exposed-agent-with-shell",
        severity: Severity::High,
        summary: "An agent exposed to untrusted input may run shell commands, so an injection becomes code execution on the runner.",
        help: "Do not grant `Bash` (or a bypass such as `--dangerously-skip-permissions` or `--yolo`) to agents on untrusted events. If the agent needs GitHub, allow exact commands that cannot run other code, such as `Bash(gh issue view:*)`. If it needs any other command, run it in a job with no secrets, and accept this finding with a reason.",
        references: &["https://adnanthekhan.com/posts/clinejection/"],
    },
    Rule {
        id: "SAN105",
        name: "cache-poisoning-path",
        severity: Severity::Critical,
        summary: "An exposed agent with a shell runs in the default branch's cache scope, and a workflow that holds secrets restores caches from it.",
        help: "Keep shell-capable agents off untrusted events, or never restore Actions caches in jobs that hold publishing credentials. Prefer OIDC trusted publishing so there is no long-lived token to steal.",
        references: &[
            "https://adnanthekhan.com/posts/clinejection/",
            "https://snyk.io/blog/cline-supply-chain-attack-prompt-injection-github-actions/",
        ],
    },
    Rule {
        id: "SAN106",
        name: "agent-to-agent-escalation",
        severity: Severity::Critical,
        summary: "A privileged agent workflow treats comments from trusted accounts as commands, and an exposed agent can post comments as such an account.",
        help: "Never let an agent comment with a personal access token or app token that a privileged workflow trusts. Gate privileged agents on human-only signals, and do not treat bot output as an instruction.",
        references: &[
            "https://www.pillar.security/blog/ill-just-call-you-agent-to-agent-privilege-boundary-failures-in-ci-cd-on-googles-adk-repository",
        ],
    },
    Rule {
        id: "SAN107",
        name: "long-lived-publish-token",
        severity: Severity::Medium,
        summary: "A workflow publishes a package with a long-lived registry token instead of OIDC trusted publishing.",
        help: "Use trusted publishing (npm, PyPI and crates.io all support GitHub OIDC) and request `id-token: write` only in the publishing job. A stolen long-lived token keeps working until someone revokes the right one.",
        references: &[
            "https://github.com/cline/cline/security/advisories/GHSA-9ppg-jx86-fqw7",
            "https://docs.npmjs.com/trusted-publishers",
        ],
    },
    Rule {
        id: "SAN108",
        name: "vulnerable-agent-action",
        severity: Severity::High,
        summary: "`anthropics/claude-code-action` runs in a version from before 1.0.298, or in one that cannot be told. Before 1.0.298, someone without write access to the repository may be able to run commands in the job or reach its credentials.",
        help: "Use `v1`, or pin the commit of 1.0.298 or later with its version in a comment. If the old version is in `actions.lock`, run `gh actions-lock --relock`. If an old version ran on text from outsiders, replace the secrets that its workflow uses.",
        references: &[
            "https://github.com/anthropics/claude-code-action/security/advisories/GHSA-3p87-cmgv-85j2",
            "https://github.com/anthropics/claude-code-action/blob/main/docs/migration-guide.md",
            "https://docs.github.com/en/actions/concepts/security/workflow-dependency-lockfiles",
        ],
    },
    Rule {
        id: "SAN201",
        name: "claude-local-settings-committed",
        severity: Severity::Medium,
        summary: "`.claude/settings.local.json` is committed. Claude Code stores every command approved with \"don't ask again\" in it verbatim, including any password or token typed into the command.",
        help: "Remove the file from version control, add it to `.gitignore`, and rotate any credential it ever contained.",
        references: &["https://thehackernews.com/2026/11/claude-codes-dont-ask-again-file.html"],
    },
    Rule {
        id: "SAN202",
        name: "secret-in-agent-config",
        severity: Severity::Critical,
        summary: "A plaintext credential sits in an agent settings or MCP configuration file, which agents read and infostealers collect.",
        help: "Rotate the credential. Reference it from the environment or a secret manager instead (`${VAR}`), and keep the file out of version control.",
        references: &[
            "https://thehackernews.com/2026/11/claude-codes-dont-ask-again-file.html",
            "https://github.com/webpro255/awesome-ai-agent-attacks/blob/main/incidents/2026-Q3.md",
        ],
    },
    Rule {
        id: "SAN203",
        name: "permission-bypass",
        severity: Severity::Medium,
        summary: "An agent is configured to run any command without approval (`bypassPermissions`, `Bash(*)`, `--dangerously-skip-permissions`, `--yolo`).",
        help: "Allow specific commands instead, and run unattended agents inside an OS sandbox with no credentials.",
        references: &["https://news.ycombinator.com/item?id=46268222"],
    },
    Rule {
        id: "SAN204",
        name: "unpinned-mcp-server",
        severity: Severity::Low,
        summary: "An MCP server is launched from a package or image without a pinned version, so a compromised release runs with the agent's privileges.",
        help: "Pin the exact version (`pkg@1.2.3`, `pkg==1.2.3`, an image digest), and update deliberately.",
        references: &["https://www.wiz.io/blog/trivy-compromised-teampcp-supply-chain-attack"],
    },
    Rule {
        id: COMMAND,
        name: "startup-command",
        severity: Severity::Medium,
        summary: "Settings in the repository run a command on the computer of whoever opens it, without a question or after a general one about trust in the folder.",
        help: "Read the command, and the script it runs, before you trust the folder. If nobody in the project knows it, do not open the repository, and find out who added it. If it belongs there, accept this finding with a reason and with its whole `message`. Then it comes back when the command changes.",
        references: &[
            "https://www.air.security/blog-posts/ai-hulud",
            "https://code.claude.com/docs/en/permissions#what-runs-before-you-trust-a-folder",
            "https://code.visualstudio.com/docs/editing/workspaces/workspace-trust",
        ],
    },
    Rule {
        id: UNREAD,
        name: "file-not-analyzed",
        severity: Severity::High,
        summary: "A workflow, agent configuration or suppression file could not be read or parsed, so whatever is in it is missing from this report.",
        help: "Fix the file so that it parses, or leave it out on purpose with `--exclude`.",
        references: &[],
    },
];

/// The rule for files that could not be analyzed.
pub const UNREAD: &str = "SAN301";

/// The rule for commands that settings run by themselves.
pub const COMMAND: &str = "SAN205";

/// The catalog entry for a rule identifier.
///
/// # Panics
/// Panics if `id` is not in [`RULES`]; rule identifiers are compile-time constants.
#[must_use]
#[allow(clippy::expect_used)]
pub fn rule(id: &str) -> &'static Rule {
    RULES
        .iter()
        .find(|rule| rule.id == id)
        .expect("rule identifiers come from the catalog")
}

/// Where a finding points.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub struct Location {
    /// Path relative to the scanned root, with forward slashes.
    pub file: String,
    /// 1-based line.
    pub line: usize,
    /// 1-based column.
    pub column: usize,
}

/// One step of an attack path. Node identifiers use the kernel's vocabulary where it fits
/// (`feed://`, `agent://`, `credential://`, `ci_cache://`), so a static path and the runtime
/// contact graph describe the same things.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Hop {
    /// Node identifier.
    pub node: String,
    /// Node kind: `feed`, `agent`, `job`, `credential`, `grant`, `ci_cache` or `channel`.
    pub kind: &'static str,
    /// Human-readable label.
    pub label: String,
    /// Where the node is defined, when it is in a scanned file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<Location>,
}

/// A finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    /// Rule identifier.
    pub rule: &'static str,
    /// Rule name.
    pub name: &'static str,
    /// Severity, possibly raised above the rule's default.
    pub severity: Severity,
    /// What is wrong, specifically.
    pub message: String,
    /// Where.
    pub location: Location,
    /// The attack path, from untrusted input to the component that holds authority.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub path: Vec<Hop>,
    /// The authority reachable from the end of the path: secrets and token scopes.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub reaches: Vec<Hop>,
}

impl Finding {
    /// A finding for `rule` at its default severity.
    #[must_use]
    pub fn new(rule_id: &'static str, message: String, location: Location, path: Vec<Hop>) -> Self {
        let rule = rule(rule_id);
        Self {
            rule: rule.id,
            name: rule.name,
            severity: rule.severity,
            message,
            location,
            path,
            reaches: Vec::new(),
        }
    }

    /// The same finding, with the authority reachable from the end of its path.
    #[must_use]
    pub fn reaching(mut self, reaches: Vec<Hop>) -> Self {
        self.reaches = reaches;
        self
    }

    /// The same finding at another severity.
    #[must_use]
    pub fn with_severity(mut self, severity: Severity) -> Self {
        self.severity = severity;
        self
    }
}

/// A node of the attack graph.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct GraphNode {
    /// Identifier.
    pub id: String,
    /// Kind.
    pub kind: &'static str,
    /// Label.
    pub label: String,
}

/// An edge of the attack graph.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct GraphEdge {
    /// Source node.
    pub from: String,
    /// Destination node.
    pub to: String,
}

/// Every attack path merged into one graph.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Graph {
    /// Nodes, sorted by identifier.
    pub nodes: Vec<GraphNode>,
    /// Edges, sorted.
    pub edges: Vec<GraphEdge>,
}

impl Graph {
    fn from_findings(findings: &[Finding]) -> Self {
        let mut nodes = BTreeMap::new();
        let mut edges = BTreeSet::new();
        for finding in findings {
            for hop in finding.path.iter().chain(finding.reaches.iter()) {
                nodes.entry(hop.node.clone()).or_insert_with(|| GraphNode {
                    id: hop.node.clone(),
                    kind: hop.kind,
                    label: hop.label.clone(),
                });
            }
            for pair in finding.path.windows(2) {
                edges.insert(GraphEdge {
                    from: pair[0].node.clone(),
                    to: pair[1].node.clone(),
                });
            }
            if let Some(last) = finding.path.last() {
                for target in &finding.reaches {
                    edges.insert(GraphEdge {
                        from: last.node.clone(),
                        to: target.node.clone(),
                    });
                }
            }
        }
        Self {
            nodes: nodes.into_values().collect(),
            edges: edges.into_iter().collect(),
        }
    }
}

/// A file that could not be analyzed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileError {
    /// The file.
    pub file: String,
    /// Why.
    pub message: String,
}

/// Something the reader should know that is not a finding: a script that was not followed, or a
/// suppression that matches nothing.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Note {
    /// Where.
    pub location: Location,
    /// What.
    pub message: String,
}

/// A finding someone accepted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Suppressed {
    /// The written reason.
    pub reason: String,
    /// The finding.
    #[serde(flatten)]
    pub finding: Finding,
}

/// What a scan collected, before it is sorted and counted.
#[derive(Debug, Clone, Default)]
pub struct Collected {
    /// Every finding.
    pub findings: Vec<Finding>,
    /// Number of files analyzed.
    pub files_scanned: usize,
    /// Files that could not be analyzed.
    pub errors: Vec<FileError>,
    /// Everything else worth saying.
    pub notes: Vec<Note>,
    /// Which findings are accepted.
    pub suppressions: Vec<Suppression>,
}

/// The result of a scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    /// Always `sanitaire`.
    pub tool: &'static str,
    /// Version of the scanner.
    pub version: &'static str,
    /// Number of files analyzed.
    pub files_scanned: usize,
    /// Number of findings per severity, without the suppressed ones.
    pub summary: BTreeMap<&'static str, usize>,
    /// Number of suppressed findings per severity.
    pub suppressed_summary: BTreeMap<&'static str, usize>,
    /// Findings, most severe first.
    pub findings: Vec<Finding>,
    /// Findings accepted in `.sanitaire-scan.yml`, with the reasons.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub suppressed: Vec<Suppressed>,
    /// Every attack path merged into one graph.
    pub graph: Graph,
    /// Files that could not be analyzed. Each is a `SAN301` finding too.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<FileError>,
    /// What was not followed, and suppressions that match nothing.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<Note>,
}

fn count<'f>(findings: impl Iterator<Item = &'f Finding>) -> BTreeMap<&'static str, usize> {
    let mut counts = [
        Severity::Low,
        Severity::Medium,
        Severity::High,
        Severity::Critical,
    ]
    .map(|severity| (severity.name(), 0))
    .into_iter()
    .collect::<BTreeMap<_, _>>();
    for finding in findings {
        *counts.entry(finding.severity.name()).or_default() += 1;
    }
    counts
}

impl Report {
    /// Assembles a report: turns unread files into findings, sorts findings (most severe first,
    /// then by location), sets the suppressed ones apart, counts both, and builds the attack graph.
    #[must_use]
    pub fn new(collected: Collected) -> Self {
        let Collected {
            mut findings,
            files_scanned,
            errors,
            mut notes,
            suppressions,
        } = collected;
        findings.extend(errors.iter().map(|error| {
            Finding::new(
                UNREAD,
                format!(
                    "This file could not be analyzed ({}). Whatever is in it is missing from this report.",
                    error.message
                ),
                Location {
                    file: error.file.clone(),
                    line: 1,
                    column: 1,
                },
                Vec::new(),
            )
        }));
        findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.location.cmp(&b.location))
                .then_with(|| a.rule.cmp(b.rule))
                .then_with(|| a.message.cmp(&b.message))
        });
        findings.dedup();

        let mut used = vec![false; suppressions.len()];
        let mut open = Vec::new();
        let mut suppressed = Vec::new();
        for finding in findings {
            // The suppression file cannot excuse its own mistakes.
            let accepted = suppressions.iter().position(|suppression| {
                finding.location.file != suppress::FILE && suppression.covers(&finding)
            });
            match accepted {
                Some(index) => {
                    used[index] = true;
                    suppressed.push(Suppressed {
                        reason: suppressions[index].reason.clone(),
                        finding,
                    });
                }
                None => open.push(finding),
            }
        }
        for (suppression, _) in suppressions.iter().zip(&used).filter(|(_, used)| !**used) {
            notes.push(Note {
                location: Location {
                    file: suppress::FILE.to_owned(),
                    line: suppression.line,
                    column: 1,
                },
                message: format!(
                    "this suppression of {} in {} matches no finding",
                    suppression.rule, suppression.file
                ),
            });
        }
        notes.sort();
        notes.dedup();
        Self {
            tool: "sanitaire",
            version: env!("CARGO_PKG_VERSION"),
            files_scanned,
            summary: count(open.iter()),
            suppressed_summary: count(suppressed.iter().map(|accepted| &accepted.finding)),
            graph: Graph::from_findings(&open),
            findings: open,
            suppressed,
            errors,
            notes,
        }
    }

    /// Number of files that could not be analyzed. Accepting one does not make it analyzed, so
    /// those count too.
    #[must_use]
    pub fn unread(&self) -> usize {
        let accepted = self.suppressed.iter().map(|accepted| &accepted.finding);
        self.findings
            .iter()
            .chain(accepted)
            .filter(|finding| finding.rule == UNREAD)
            .count()
    }

    /// The severity to judge the scan by: that of the most severe finding, without suppressed
    /// ones. A file that could not be analyzed could hold anything, so it counts as critical.
    #[must_use]
    pub fn worst(&self) -> Option<Severity> {
        self.findings
            .iter()
            .map(|finding| {
                if finding.rule == UNREAD {
                    Severity::Critical
                } else {
                    finding.severity
                }
            })
            .max()
    }
}
